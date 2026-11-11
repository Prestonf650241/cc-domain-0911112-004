from tests.support import Case
from sealvault.codec import sha256
from sealvault.transfer.fetches import Fetches, strong_etag, parse_content_range
from sealvault import quotas


class FetchDomain(Case):
    def setUp(self):
        super().setUp()
        self.fetches = Fetches(self.db)
        self.data = b'0123456789abcdef' * 4
        self.digest = sha256(self.data)
        self.total = len(self.data)
        self.expires = '2026-12-01T00:00:00Z'

    def begin(self, fetch_id='fetch-a', path_value=None, digest=None):
        path_value = path_value or f'evidence/{fetch_id}.bin'
        return self.fetches.begin(fetch_id, 'case-a', path_value, digest or self.digest, 'collector', self.expires)

    def anchor_partial(self, fetch_id, end_exclusive=16):
        """建立已绑定强验证器与总长、但仅确认前 end_exclusive 字节的真实续传状态。"""
        self.begin(fetch_id)
        # 用一次完整整体响应建立验证器与总长锚点（随即进入 verified），再删除区间回到续传形态。
        self.fetches.accept_full(fetch_id, 'collector', '"v1"', self.total, self.data)
        self.db.execute('DELETE FROM fetch_ranges')
        self.db.execute("UPDATE fetches SET state='receiving',object_digest=NULL")
        if end_exclusive:
            self.fetches.accept_range(fetch_id, 'collector', '"v1"', f'bytes 0-{end_exclusive - 1}/{self.total}', self.data[:end_exclusive], 0, end_exclusive - 1)
        return fetch_id

    def test_begin_binds_case_path_and_digest_and_is_idempotent(self):
        first = self.begin('fetch-a', 'evidence/bag.bin')
        self.assertEqual(first['state'], 'receiving')
        self.assertIsNone(first['etag'])
        self.assertEqual(first['missing_ranges'], [])
        again = self.begin('fetch-a', 'evidence/bag.bin')
        self.assertEqual(again['fetch_id'], 'fetch-a')
        self.error('fetch_conflict', self.fetches.begin, 'fetch-a', 'case-a', 'evidence/other.bin', self.digest, 'collector', self.expires)
        self.error('fetch_binding_exists', self.fetches.begin, 'fetch-b', 'case-a', 'evidence/bag.bin', self.digest, 'collector', self.expires)

    def test_weak_etag_rejected_before_any_byte_is_kept(self):
        self.begin()
        self.error('fetch_weak_etag', strong_etag, 'W/"weak"')
        self.error('fetch_weak_etag', strong_etag, 'w/"weak"')
        self.error('fetch_etag', strong_etag, 'revision-1')
        self.assertEqual(strong_etag('"v1"'), '"v1"')
        self.error('fetch_weak_etag', self.fetches.accept_full, 'fetch-a', 'collector', 'W/"weak"', 4, b'abcd')
        self.assertEqual(self.db.scalar('SELECT COUNT(*) FROM fetch_ranges'), 0)
        self.assertEqual(self.fetches.get('fetch-a')['state'], 'receiving')

    def test_full_response_verifies_and_enters_object_store(self):
        self.begin()
        full = self.fetches.accept_full('fetch-a', 'collector', '"v1"', self.total, self.data)
        self.assertEqual(full['state'], 'verified')
        self.assertEqual(full['confirmed_bytes'], self.total)
        self.assertEqual(full['missing_ranges'], [])
        self.assertEqual(self.vault.objects.read(self.digest), self.data)

    def test_first_partial_response_anchors_entity_from_byte_zero(self):
        self.begin()
        anchored = self.fetches.accept_range('fetch-a', 'collector', '"v1"', f'bytes 0-15/{self.total}', self.data[:16], 0, 15)
        self.assertEqual(anchored['etag'], '"v1"')
        self.assertEqual(anchored['total_size'], self.total)
        self.assertEqual(anchored['missing_ranges'][0], [16, self.total - 1])
        # 非零起点的 206 不能在无锚点时建立实体
        self.begin('fetch-mid')
        self.error('fetch_range_before_full', self.fetches.accept_range, 'fetch-mid', 'collector', '"v1"', f'bytes 16-31/{self.total}', self.data[16:32], 16, 31)

    def test_partial_ranges_require_bound_entity_and_matching_content_range(self):
        self.anchor_partial('fetch-a', 16)
        first = self.fetches.get('fetch-a')
        self.assertEqual(first['missing_ranges'][0], [16, self.total - 1])
        # 起点不吻合：Content-Range 与请求区间不一致
        self.error('fetch_content_range', self.fetches.accept_range, 'fetch-a', 'collector', '"v1"', f'bytes 17-31/{self.total}', self.data[16:32], 16, 31)
        # 声明总长变化
        self.error('fetch_length_changed', parse_content_range, f'bytes 16-31/{self.total + 1}', self.total)
        # 验证器变化单独分类
        self.error('fetch_validator_changed', self.fetches.accept_range, 'fetch-a', 'collector', '"v2"', f'bytes 16-31/{self.total}', self.data[16:32], 16, 31)

    def test_range_end_may_be_clamped_to_entity_tail(self):
        # 请求终点超过文件尾时，服务器合法收敛到末尾，不应误判为 Content-Range 错误
        self.begin()
        tail_start = self.total - 8
        session = self.fetches.accept_range('fetch-a', 'collector', '"v1"', f'bytes 0-{self.total - 1}/{self.total}', self.data, 0, self.total - 1)
        self.assertEqual(session['state'], 'verified')

    def test_resume_completes_with_contiguous_verified_ranges(self):
        self.anchor_partial('fetch-a', 16)
        session = self.fetches.accept_range('fetch-a', 'collector', '"v1"', f'bytes 16-63/{self.total}', self.data[16:], 16, 63)
        self.assertEqual(session['state'], 'verified')
        self.assertEqual(session['missing_ranges'], [])
        self.assertEqual(self.vault.objects.read(self.digest), self.data)

    def test_200_fallback_restarts_and_never_splices_old_bytes(self):
        self.anchor_partial('fetch-a', 16)
        changed = self.data.replace(b'0', b'X', 1)
        # 同地址整体回退：旧确认区间必须全部丢弃，restarts 增加，绝不拼接；换版内容摘要不符被拒
        self.error('fetch_digest', self.fetches.accept_full, 'fetch-a', 'collector', '"v1"', len(changed), changed)
        session = self.fetches.get('fetch-a')
        self.assertEqual(session['state'], 'rejected')
        self.assertEqual(session['restarts'], 1)
        self.assertEqual(session['verified_ranges'], [(0, len(changed) - 1, '"v1"')])
        self.assertEqual(self.db.scalar('SELECT COUNT(*) FROM fetch_ranges'), 1)
        # 换版字节不得入对象库；先前验证过的正确对象保持原样
        self.assertIsNone(self.db.one('SELECT digest FROM objects WHERE digest=?', (sha256(changed),)))
        self.assertEqual(self.vault.objects.read(self.digest), self.data)

    def test_truncation_is_distinct_from_digest_mismatch(self):
        self.begin()
        self.error('fetch_truncated', self.fetches.accept_full, 'fetch-a', 'collector', '"v1"', self.total, self.data[:-4])
        self.assertEqual(self.fetches.get('fetch-a')['state'], 'rejected')

        self.begin('fetch-b')
        wrong = bytes((value ^ 0xFF) & 0xFF for value in self.data)
        self.error('fetch_digest', self.fetches.accept_full, 'fetch-b', 'collector', '"v1"', len(wrong), wrong)
        self.assertEqual(self.fetches.get('fetch-b')['state'], 'rejected')
        self.assertIsNone(self.db.one('SELECT digest FROM objects WHERE digest=?', (self.digest,)))

    def test_partial_truncation_uses_its_own_classification(self):
        self.anchor_partial('fetch-a', 16)
        body = self.data[16:30]  # 比声明区间短
        self.error('fetch_truncated', self.fetches.accept_range, 'fetch-a', 'collector', '"v1"', f'bytes 16-31/{self.total}', body, 16, 31)
        self.assertEqual(self.fetches.get('fetch-a')['state'], 'rejected')

    def test_416_and_validator_change_are_separate_states(self):
        self.anchor_partial('fetch-a', 16)
        self.error('fetch_range_unsatisfiable', self.fetches.unsatisfiable, 'fetch-a', 'collector')
        self.assertEqual(self.fetches.get('fetch-a')['state'], 'rejected')

        self.anchor_partial('fetch-b', 16)
        self.error('fetch_validator_changed', self.fetches.validator_changed, 'fetch-b', 'collector', '"v2"')
        self.assertEqual(self.fetches.get('fetch-b')['state'], 'rejected')

    def test_overlapping_duplicate_and_conflicting_ranges(self):
        self.anchor_partial('fetch-a', 16)
        again = self.fetches.accept_range('fetch-a', 'collector', '"v1"', f'bytes 0-15/{self.total}', self.data[:16], 0, 15)
        self.assertEqual(len(again['verified_ranges']), 1)
        different = bytes((value ^ 0x01) for value in self.data[:16])
        self.error('fetch_range_conflict', self.fetches.accept_range, 'fetch-a', 'collector', '"v1"', f'bytes 0-15/{self.total}', different, 0, 15)
        # 重叠校验在仍接收的独立会话上进行
        self.anchor_partial('fetch-b', 16)
        self.error('fetch_range_overlap', self.fetches.accept_range, 'fetch-b', 'collector', '"v1"', f'bytes 8-23/{self.total}', self.data[8:24], 8, 23)

    def test_cancel_and_expiry_release_staging(self):
        self.anchor_partial('fetch-a', 16)
        self.assertGreaterEqual(quotas.usage(self.db)['reserved_fetch_bytes'], 16)
        cancelled = self.fetches.cancel('fetch-a', 'collector', 'supplier withdrawn')
        self.assertEqual(cancelled['state'], 'cancelled')
        self.assertEqual(self.db.scalar('SELECT COUNT(*) FROM fetch_ranges'), 0)
        self.assertEqual(quotas.usage(self.db)['reserved_fetch_bytes'], 0)

        self.anchor_partial('fetch-b', 16)
        self.clock.set('2026-12-02T00:00:00Z')
        result = self.vault.collector.expire_temporary('admin')
        self.assertIn('fetch-b', result['fetches'])
        self.assertEqual(self.fetches.get('fetch-b')['state'], 'expired')
        self.assertEqual(self.db.scalar('SELECT COUNT(*) FROM fetch_ranges'), 0)

    def test_quota_blocks_oversized_fetch(self):
        quotas.configure(self.db, 0, 10**9, 1000, 8, 'admin', 'tight staging')
        self.begin()
        self.error('quota_fetch', self.fetches.accept_full, 'fetch-a', 'collector', '"v1"', self.total, self.data)
        self.assertEqual(self.fetches.get('fetch-a')['state'], 'receiving')

    def test_attach_happy_path_then_sealed_and_revision_blocks_keep_object(self):
        case = self.add_case()
        self.begin('fetch-a', 'evidence/bag.bin')
        self.fetches.accept_full('fetch-a', 'collector', '"v1"', self.total, self.data)
        session = self.fetches.attach('fetch-a', 'collector')
        self.assertEqual(session['state'], 'verified')
        attached = self.vault.cases.get('case-a')
        paths = {entry['path']: entry for entry in attached['entries']}
        self.assertIn('evidence/bag.bin', paths)
        self.assertEqual(paths['evidence/bag.bin']['digest'], self.digest)
        self.assertEqual(attached['revision'], case['revision'] + 1)

        # 案件已封存：保留对象与原因，不强行附加
        self.begin('fetch-sealed', 'evidence/sealed.bin')
        self.fetches.accept_full('fetch-sealed', 'collector', '"v1"', self.total, self.data)
        self.seal()
        blocked = self.fetches.attach('fetch-sealed', 'collector')
        self.assertEqual(blocked['state'], 'blocked')
        self.assertEqual(blocked['blocked_reason'], 'case_state')
        self.assertEqual(blocked['blocked']['reason_code'], 'case_state')
        self.assertEqual(self.vault.objects.read(self.digest), self.data)
        self.assertEqual(self.fetches.attach('fetch-sealed', 'collector')['state'], 'blocked')

        # 版本改变：revision 围栏（用一个新草稿案件，先制造一次版本推进）
        self.vault.cases.create('case-b', 'Second', 'collector')
        self.fetches.begin('fetch-rev', 'case-b', 'evidence/rev.bin', self.digest, 'collector', self.expires)
        self.fetches.accept_full('fetch-rev', 'collector', '"v1"', self.total, self.data)
        stale = self.vault.cases.get('case-b')['revision']
        item = self.vault.objects.put(b'revision-marker')
        self.vault.cases.attach('case-b', stale, 'collector', {'path': 'marker.txt', 'digest': item['digest'], 'size': len(b'revision-marker'), 'media_type': 'text/plain', 'metadata': {}})
        blocked = self.fetches.attach('fetch-rev', 'collector')
        self.assertEqual(blocked['state'], 'blocked')
        self.assertEqual(blocked['blocked_reason'], 'case_revision')
        self.assertEqual(self.vault.objects.read(self.digest), self.data)

        # 非所有者不能附加
        self.begin('fetch-owner', 'evidence/owner.bin')
        self.fetches.accept_full('fetch-owner', 'collector', '"v1"', self.total, self.data)
        self.error('fetch_owner', self.fetches.attach, 'fetch-owner', 'other')

    def test_parallel_fetches_keep_independent_ranges(self):
        other = b'other-bytes'
        self.fetches.begin('p1', 'case-a', 'evidence/same.bin', self.digest, 'collector', self.expires)
        self.fetches.begin('p2', 'case-a', 'evidence/other.bin', sha256(other), 'collector', self.expires)
        self.fetches.accept_full('p1', 'collector', '"v1"', self.total, self.data)
        self.assertEqual(self.fetches.get('p1')['state'], 'verified')
        self.assertEqual(self.fetches.get('p2')['state'], 'receiving')
        self.assertEqual(self.db.scalar('SELECT COUNT(*) FROM fetch_ranges WHERE fetch_id=?', ('p2',)), 0)
