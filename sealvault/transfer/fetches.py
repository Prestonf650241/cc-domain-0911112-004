"""基于 HTTP 字节范围的单附件断点续传采集。

一次采集（fetch）绑定案件标识、逻辑路径与期望整文件摘要，记录远端强验证器
（ETag）、声明总长与已经过逐段校验的确认区间。任何分段都必须能在不混入换版
字节的前提下拼接，整件摘要通过前对象不得进入对象库。
"""
from sealvault.codec import key, checksum, integer, timestamp, canonical, sha256, fail, text, path, VaultError
from sealvault.objects import Objects, MAX_OBJECT
from sealvault.custody import actors
from sealvault.custody.cases import Cases
from sealvault import quotas

DDL = '''
CREATE TABLE IF NOT EXISTS fetches(fetch_id TEXT PRIMARY KEY,case_id TEXT NOT NULL,logical_path TEXT NOT NULL,expected_digest TEXT NOT NULL,total_size INTEGER,etag TEXT,state TEXT NOT NULL,owner TEXT NOT NULL,expires_at TEXT NOT NULL,restarts INTEGER NOT NULL DEFAULT 0,object_digest TEXT,blocked_reason TEXT,case_revision INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS fetch_binding ON fetches(case_id,logical_path,expected_digest);
CREATE TABLE IF NOT EXISTS fetch_ranges(fetch_id TEXT NOT NULL,start_offset INTEGER NOT NULL,end_offset INTEGER NOT NULL,etag TEXT NOT NULL,content BLOB NOT NULL,PRIMARY KEY(fetch_id,start_offset,end_offset));
CREATE TABLE IF NOT EXISTS fetch_blocked(fetch_id TEXT PRIMARY KEY,reason_code TEXT NOT NULL,reason TEXT NOT NULL,at TEXT NOT NULL);
'''


def _column_exists(db, table, column):
    return any(row['name'] == column for row in db.all(f'PRAGMA table_info({table})'))


def strong_etag(value):
    """RFC 7232 强验证器：必须带引号且不得是 W/ 弱验证器。"""
    if not isinstance(value, str) or not value:
        fail('fetch_etag', 'Remote entity must present a strong ETag validator')
    if value.startswith('W/') or value.startswith('w/'):
        fail('fetch_weak_etag', 'Weak validators cannot support byte-identical resume', etag=value)
    if len(value) > 1024 or not (value.startswith('"') and value.endswith('"')):
        fail('fetch_etag', 'ETag must be a quoted strong validator', etag=value)
    return value


def parse_content_range(header, total_size):
    """解析 206 的 Content-Range，必须与本地期望的请求区间和总长吻合。"""
    if not isinstance(header, str):
        fail('fetch_content_range', 'Partial response must carry Content-Range')
    prefix = 'bytes '
    if not header.startswith(prefix) or '/' not in header:
        fail('fetch_content_range', 'Malformed Content-Range header', header=header)
    span, _, declared_total = header[len(prefix):].partition('/')
    try:
        if '-' not in span:
            raise ValueError
        start_text, end_text = span.split('-')
        start, end = int(start_text), int(end_text)
        declared = int(declared_total)
    except ValueError:
        fail('fetch_content_range', 'Malformed Content-Range header', header=header)
    if start < 0 or end < start or declared < 0 or end >= declared:
        fail('fetch_content_range', 'Content-Range describes an impossible interval', header=header)
    if total_size is not None and declared != total_size:
        fail('fetch_length_changed', 'Content-Range total length differs from bound declaration', declared=declared, expected=total_size)
    return start, end, declared


class Fetches:
    def __init__(self, database):
        self.db = database
        self.objects = Objects(database)
        self.cases = Cases(database)
        if database.depth:
            fail('fetch_transaction', 'Initialize fetch desk outside transactions')
        database.connection.executescript(DDL)
        if not _column_exists(database, 'fetches', 'case_revision'):
            database.execute('ALTER TABLE fetches ADD COLUMN case_revision INTEGER')

    def begin(self, fetch_id, case_id, logical_path, expected_digest, owner, expires_at):
        key(fetch_id)
        key(case_id)
        path(logical_path)
        checksum(expected_digest)
        actors.require(self.db, owner, {'collector', 'custodian'})
        expires_at = timestamp(expires_at)
        if expires_at <= self.db.clock():
            fail('fetch_expiry', 'Fetch session must expire in future')
        with self.db.transaction():
            prior = self.db.one('SELECT * FROM fetches WHERE fetch_id=?', (fetch_id,))
            if prior:
                binding = (prior['case_id'], prior['logical_path'], prior['expected_digest'], prior['owner'], prior['expires_at'])
                if binding != (case_id, logical_path, expected_digest, owner, expires_at):
                    fail('fetch_conflict', 'Fetch identifier binds another case, path, digest or owner')
                return self.get(fetch_id)
            bound = self.db.one('SELECT fetch_id,state FROM fetches WHERE case_id=? AND logical_path=? AND expected_digest=?', (case_id, logical_path, expected_digest))
            if bound:
                fail('fetch_binding_exists', 'The same case, path and digest already bind another fetch', fetch_id=bound['fetch_id'], state=bound['state'])
            quotas.fetch_capacity(self.db, 0)
            self.db.execute("INSERT INTO fetches(fetch_id,case_id,logical_path,expected_digest,total_size,etag,state,owner,expires_at,restarts) VALUES(?,?,?,?,NULL,NULL,'receiving',?,?,0)", (fetch_id, case_id, logical_path, expected_digest, owner, expires_at))
            self.db.log('fetch.started', {'fetch_id': fetch_id, 'case_id': case_id, 'path': logical_path, 'expected_digest': expected_digest})
            return self.get(fetch_id)

    def get(self, fetch_id):
        row = self.db.one('SELECT * FROM fetches WHERE fetch_id=?', (fetch_id,))
        if row is None:
            fail('fetch_missing', 'Fetch session does not exist')
        row['verified_ranges'] = self._ranges(fetch_id)
        row['confirmed_bytes'] = sum(end - start + 1 for start, end, _etag in row['verified_ranges'])
        row['missing_ranges'] = self._missing(fetch_id)
        row['expired'] = row['expires_at'] <= self.db.clock()
        blocked = self.db.one('SELECT * FROM fetch_blocked WHERE fetch_id=?', (fetch_id,))
        row['blocked'] = blocked
        return row

    def _ranges(self, fetch_id):
        return [(item['start_offset'], item['end_offset'], item['etag']) for item in self.db.all('SELECT start_offset,end_offset,etag FROM fetch_ranges WHERE fetch_id=? ORDER BY start_offset', (fetch_id,))]

    def _missing(self, fetch_id):
        row = self.db.one('SELECT total_size FROM fetches WHERE fetch_id=?', (fetch_id,))
        if row is None or row['total_size'] is None:
            return []
        missing = []
        cursor = 0
        for start, end, _etag in self._ranges(fetch_id):
            if start > cursor:
                missing.append([cursor, start - 1])
            cursor = max(cursor, end + 1)
        if cursor < row['total_size']:
            missing.append([cursor, row['total_size'] - 1])
        return missing

    def _live(self, fetch_id, owner):
        actors.require(self.db, owner)
        session = self.get(fetch_id)
        if session['owner'] != owner:
            fail('fetch_owner', 'Fetch session belongs to another actor')
        if session['state'] != 'receiving':
            fail('fetch_state', 'Fetch session is no longer receiving', state=session['state'])
        if session['expired']:
            fail('fetch_expired', 'Fetch session has expired')
        return session

    def accept_full(self, fetch_id, owner, etag, declared_length, content):
        """处理 200 整体回退或首次整体响应；绝不接在旧字节后面。"""
        strong_etag(etag)
        integer(declared_length, 'declared_length', 0, MAX_OBJECT)
        if not isinstance(content, bytes) or len(content) > MAX_OBJECT:
            fail('fetch_content', 'Fetch content must be bounded bytes')
        rejection = []

        def work():
            session = self._live(fetch_id, owner)
            delivered = len(content)
            if delivered != declared_length:
                self._reject(rejection, 'fetch_truncated', 'Response body length differs from Content-Length', delivered=delivered, declared=declared_length)
            if session['total_size'] is not None and declared_length != session['total_size']:
                self._reject(rejection, 'fetch_length_changed', 'Whole-response length differs from bound declaration', declared=declared_length, expected=session['total_size'])
            quotas.fetch_capacity(self.db, declared_length)
            restarted = session['etag'] is not None and (session['etag'] != etag or bool(session['verified_ranges']))
            self.db.execute('DELETE FROM fetch_ranges WHERE fetch_id=?', (fetch_id,))
            self.db.execute('INSERT INTO fetch_ranges VALUES(?,?,?,?,?)', (fetch_id, 0, declared_length - 1, etag, content))
            self.db.execute('UPDATE fetches SET total_size=?,etag=?,restarts=restarts+? WHERE fetch_id=?', (declared_length, etag, 1 if restarted else 0, fetch_id))
            self.db.log('fetch.full_received', {'fetch_id': fetch_id, 'etag': etag, 'size': declared_length, 'restarted': restarted})
            return self._complete_if_possible(fetch_id, rejection)

        return self._guarded(fetch_id, work, rejection)

    def accept_range(self, fetch_id, owner, etag, content_range, content, requested_start, requested_end):
        """处理 206 部分响应，校验验证器与 Content-Range 后只记录确认区间。"""
        strong_etag(etag)
        integer(requested_start, 'requested_start', 0, MAX_OBJECT)
        integer(requested_end, 'requested_end', 0, MAX_OBJECT)
        if requested_end < requested_start:
            fail('fetch_request_range', 'Requested range end precedes its start')
        if not isinstance(content, bytes) or len(content) > MAX_OBJECT:
            fail('fetch_content', 'Fetch content must be bounded bytes')
        rejection = []

        def work():
            session = self._live(fetch_id, owner)
            anchoring = session['etag'] is None or session['total_size'] is None
            if anchoring:
                # 首个 206 即建立实体锚点：只接受从字节 0 开始的区间，避免把中段误当全文起点。
                if requested_start != 0:
                    fail('fetch_range_before_full', 'A partial response requires a previously bound entity and length')
                start, end, total = parse_content_range(content_range, None)
                if start != 0 or end > requested_end:
                    fail('fetch_content_range', 'Content-Range does not satisfy the requested interval', requested=[requested_start, requested_end], received=[start, end])
                quotas.fetch_capacity(self.db, total)
                self.db.execute('UPDATE fetches SET total_size=?,etag=? WHERE fetch_id=?', (total, etag, fetch_id))
                self.db.log('fetch.anchored', {'fetch_id': fetch_id, 'etag': etag, 'total_size': total})
                session = self.get(fetch_id)
            if etag != session['etag']:
                self._reject(rejection, 'fetch_validator_changed', 'Partial response validator differs from bound entity', bound=session['etag'], received=etag)
            start, end, total = parse_content_range(content_range, session['total_size'])
            # 起点必须精确吻合；终点允许服务器向文件尾收敛，但不得超出请求区间。
            if start != requested_start or end > requested_end:
                fail('fetch_content_range', 'Content-Range does not satisfy the requested interval', requested=[requested_start, requested_end], received=[start, end])
            expected_length = end - start + 1
            if len(content) != expected_length:
                self._reject(rejection, 'fetch_truncated', 'Partial body length differs from Content-Range', delivered=len(content), expected=expected_length)
            prior = self.db.one('SELECT etag,content FROM fetch_ranges WHERE fetch_id=? AND start_offset=? AND end_offset=?', (fetch_id, start, end))
            if prior:
                if prior['etag'] != etag or prior['content'] != content:
                    self._reject(rejection, 'fetch_range_conflict', 'Same interval already binds different verified bytes', start=start, end=end)
                return self.get(fetch_id)
            overlapping = self.db.all('SELECT start_offset,end_offset FROM fetch_ranges WHERE fetch_id=? AND start_offset<=? AND end_offset>=?', (fetch_id, end, start))
            if overlapping:
                fail('fetch_range_overlap', 'Verified ranges must not overlap', start=start, end=end)
            self.db.execute('INSERT INTO fetch_ranges VALUES(?,?,?,?,?)', (fetch_id, start, end, etag, content))
            self.db.log('fetch.range_verified', {'fetch_id': fetch_id, 'etag': etag, 'start': start, 'end': end})
            return self._complete_if_possible(fetch_id, rejection)

        return self._guarded(fetch_id, work, rejection)

    def validator_changed(self, fetch_id, owner, received_etag):
        """远端实体换版（If-Range 失配后 ETag 变化等），单独成类处理。"""
        rejection = []

        def work():
            session = self._live(fetch_id, owner)
            self._reject(rejection, 'fetch_validator_changed', 'Remote entity changed at the same address', bound=session['etag'], received=received_etag)

        return self._guarded(fetch_id, work, rejection)

    def unsatisfiable(self, fetch_id, owner):
        """416：请求区间超出当前实体，单独成类处理。"""
        rejection = []

        def work():
            session = self._live(fetch_id, owner)
            self._reject(rejection, 'fetch_range_unsatisfiable', 'Server rejected the resume range (416)', total_size=session['total_size'])

        return self._guarded(fetch_id, work, rejection)

    def reject_truncation(self, fetch_id, owner, delivered, declared):
        """传输层检测到连接提前关闭（截短），单独成类拒绝。"""
        rejection = []

        def work():
            self._live(fetch_id, owner)
            self._reject(rejection, 'fetch_truncated', 'Connection closed before the declared body arrived', delivered=delivered, declared=declared)

        return self._guarded(fetch_id, work, rejection)

    def _guarded(self, fetch_id, work, rejection):
        with self.db.transaction():
            result = work()
        if rejection:
            code, message, details = rejection[0]
            with self.db.transaction():
                self.db.execute("UPDATE fetches SET state='rejected' WHERE fetch_id=?", (fetch_id,))
                self.db.log('fetch.rejected', {'fetch_id': fetch_id, 'code': code, 'details': details})
            fail(code, message, **details)
        return result

    def _reject(self, rejection, code, message, **details):
        # 不立即抛错：先让外层事务正常结束，再在 _guarded 中独立落库 rejected。
        rejection.append((code, message, details))

    def _complete_if_possible(self, fetch_id, rejection):
        session = self.get(fetch_id)
        if session['missing_ranges']:
            return session
        ranges = self.db.all('SELECT start_offset,end_offset,etag,content FROM fetch_ranges WHERE fetch_id=? ORDER BY start_offset', (fetch_id,))
        cursor = 0
        pieces = []
        etags = set()
        for row in ranges:
            if row['start_offset'] != cursor:
                self._reject(rejection, 'fetch_gap', 'Verified ranges cannot be assembled without a gap', cursor=cursor)
            if row['end_offset'] + 1 <= cursor:
                self._reject(rejection, 'fetch_range_overlap', 'Verified ranges overlap during assembly')
            if rejection:
                return session
            etags.add(row['etag'])
            pieces.append(row['content'])
            cursor = row['end_offset'] + 1
        if len(etags) != 1:
            self._reject(rejection, 'fetch_validator_changed', 'Assembled ranges carry different entity validators', etags=sorted(etags))
        if cursor != session['total_size']:
            self._reject(rejection, 'fetch_length_changed', 'Assembled length differs from bound declaration', assembled=cursor, expected=session['total_size'])
        if rejection:
            return session
        content = b''.join(pieces)
        actual = sha256(content)
        if actual != session['expected_digest']:
            self._reject(rejection, 'fetch_digest', 'Whole-file digest differs from the bound expectation', expected=session['expected_digest'], actual=actual)
            return session
        stored = self.objects.put(content, session['expected_digest'])
        case = self.db.one('SELECT revision FROM cases WHERE case_id=?', (session['case_id'],))
        case_revision = case['revision'] if case else None
        self.db.execute("UPDATE fetches SET state='verified',object_digest=?,case_revision=? WHERE fetch_id=?", (stored['digest'], case_revision, fetch_id))
        self.db.log('fetch.verified', {'fetch_id': fetch_id, 'object_digest': stored['digest'], 'size': len(content), 'case_revision': case_revision})
        return self.get(fetch_id)

    def cancel(self, fetch_id, owner, reason):
        reason = text(reason)
        with self.db.transaction():
            session = self._live(fetch_id, owner)
            self.db.execute("UPDATE fetches SET state='cancelled' WHERE fetch_id=?", (fetch_id,))
            self.db.execute('DELETE FROM fetch_ranges WHERE fetch_id=?', (fetch_id,))
            self.db.log('fetch.cancelled', {'fetch_id': fetch_id, 'owner': owner, 'reason': reason})
            return self.get(fetch_id)

    def attach(self, fetch_id, owner, media_type='application/octet-stream', metadata=None):
        from sealvault.codec import media_type as validate_media
        validate_media(media_type)
        metadata = {} if metadata is None else metadata
        if not isinstance(metadata, dict) or len(canonical(metadata).encode()) > 65536:
            fail('fetch_metadata', 'Attachment metadata must be a small object')
        with self.db.transaction():
            actors.require(self.db, owner)
            session = self.get(fetch_id)
            if session['owner'] != owner:
                fail('fetch_owner', 'Fetch session belongs to another actor')
            if session['state'] == 'blocked':
                return session
            if session['state'] != 'verified':
                fail('fetch_state', 'Only a verified fetch may be attached to a case', state=session['state'])
            case = self.db.one('SELECT * FROM cases WHERE case_id=?', (session['case_id'],))
            if case is None:
                return self._block(fetch_id, 'case_missing', 'Target evidence case no longer exists')
            # 再次检查交接权限与 revision：先看案件状态，再看版本是否在下载期间改变。
            if case['owner'] != owner:
                return self._block(fetch_id, 'case_owner', 'Caller no longer owns the evidence case')
            if case['state'] != 'draft':
                return self._block(fetch_id, 'case_state', 'Evidence case is sealed or abandoned and cannot accept attachments', case_state=case['state'])
            expected_revision = session['case_revision']
            if expected_revision is not None and case['revision'] != expected_revision:
                return self._block(fetch_id, 'case_revision', 'Case revision changed while the attachment was downloading', expected=expected_revision, current=case['revision'])
            entry = {'path': session['logical_path'], 'digest': session['object_digest'], 'size': session['total_size'], 'media_type': media_type, 'metadata': metadata}
            try:
                updated = self.cases.attach(case['case_id'], case['revision'], owner, entry)
            except Exception as exc:
                from sealvault.codec import VaultError
                if not isinstance(exc, VaultError):
                    raise
                return self._block(fetch_id, exc.code, str(exc))
            self.db.log('fetch.attached', {'fetch_id': fetch_id, 'case_id': case['case_id'], 'path': session['logical_path'], 'revision': updated['revision']})
            return self.get(fetch_id)

    def _block(self, fetch_id, reason_code, message, **details):
        # 保留已验证对象，仅记录不能附加的原因，绝不强行写入案件。
        self.db.execute("UPDATE fetches SET state='blocked',blocked_reason=? WHERE fetch_id=?", (reason_code, fetch_id))
        self.db.execute('INSERT OR REPLACE INTO fetch_blocked VALUES(?,?,?,?)', (fetch_id, reason_code, message, self.db.clock()))
        self.db.log('fetch.attach_blocked', {'fetch_id': fetch_id, 'reason': reason_code, 'details': details})
        return self.get(fetch_id)


def expire(db, actor):
    """过期采集释放暂存区间；已验证对象作为内容寻址对象保留。"""
    actors.require(db, actor, {'administrator'})
    with db.transaction():
        now = db.clock()
        rows = db.all("SELECT fetch_id FROM fetches WHERE state='receiving' AND expires_at<=?", (now,))
        for row in rows:
            db.execute("UPDATE fetches SET state='expired' WHERE fetch_id=?", (row['fetch_id'],))
            db.execute('DELETE FROM fetch_ranges WHERE fetch_id=?', (row['fetch_id'],))
        db.log('fetch.expired', {'actor': actor, 'fetches': [row['fetch_id'] for row in rows]})
        return {'expired': [row['fetch_id'] for row in rows]}
