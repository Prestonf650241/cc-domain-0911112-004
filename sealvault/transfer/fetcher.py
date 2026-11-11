"""合成/本地 HTTP 附件采集传输层。

只依赖标准库。传输层负责把 HTTP 响应翻译成 Fetches 域模型能区分的事件：
206 部分内容、200 整体回退、416 不可满足区间、弱/变化验证器与截短各自独立，
不在这里做任何静默重试，以免把换版字节拼进同一份证据。
"""
import http.client
import urllib.request
import urllib.error

from sealvault.codec import fail, VaultError
from sealvault.transfer.fetches import strong_etag


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def _opener():
    return urllib.request.build_opener(NoRedirect)


def fetch_once(url, start=None, end=None, if_range=None, timeout=30, headers=None):
    """发起一次 GET，返回规范化的响应描述，不触碰任何数据库状态。"""
    request_headers = dict(headers or {})
    if start is not None:
        spec = f'bytes={start}-' if end is None else f'bytes={start}-{end}'
        request_headers['Range'] = spec
        if if_range is not None:
            request_headers['If-Range'] = if_range
    request = urllib.request.Request(url, headers=request_headers, method='GET')
    try:
        response = _opener().open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        response = exc
    status = response.status if hasattr(response, 'status') else response.code
    with response:
        etag = response.headers.get('ETag')
        if status in (200, 206):
            strong_etag(etag)
        declared_length = _header_length(response)
        try:
            body = response.read()
        except http.client.IncompleteRead as exc:
            # 连接在声明长度满足前关闭：典型的响应截短，保留已到达字节并显式标记。
            raise VaultError('fetch_truncated', 'Connection closed before the declared body arrived', delivered=len(exc.partial), declared=declared_length, status=status, partial=exc.partial) from None
        result = {'status': status, 'etag': etag, 'headers': dict(response.headers), 'body': body, 'declared_length': declared_length}
        if status == 206:
            result['content_range'] = response.headers.get('Content-Range')
        return result


def _header_length(response):
    raw = response.headers.get('Content-Length')
    try:
        return int(raw) if raw is not None else None
    except ValueError:
        return None


def run(db, fetches, fetch_id, url, owner, chunk_size=65536, max_requests=10000, timeout=30, headers=None):
    """按已确认区间续传，直到整件摘要通过、预算耗尽（可后续传）或发生分类错误。"""
    from sealvault.codec import integer
    integer(chunk_size, 'chunk_size', 1, 4194304)
    integer(max_requests, 'max_requests', 1, 1000000)
    for attempt in range(max_requests):
        session = fetches.get(fetch_id)
        if session['state'] != 'receiving' or session['expired']:
            fail('fetch_state', 'Fetch session cannot continue', state=session['state'])
        anchored = session['etag'] is not None and session['total_size'] is not None
        if anchored and not session['missing_ranges']:
            return session
        before = session['confirmed_bytes']
        if anchored:
            start, bound_end = session['missing_ranges'][0]
            end = min(bound_end, start + chunk_size - 1)
        else:
            # 未锚定：用从字节 0 开始的首个 Range 建立强验证器与总长。
            start, end = 0, chunk_size - 1
        try:
            result = fetch_once(url, start=start, end=end, if_range=session['etag'], timeout=timeout, headers=headers)
        except VaultError as exc:
            if exc.code == 'fetch_truncated':
                return fetches.reject_truncation(fetch_id, owner, exc.details['delivered'], exc.details['declared'])
            raise
        status = result['status']
        if status == 416:
            return fetches.unsatisfiable(fetch_id, owner)
        if status == 200:
            # 服务器忽略 Range 或 If-Range 失配：整体回退必须从头重建，不能接在旧字节后。
            if session['etag'] is not None and result['etag'] != session['etag']:
                return fetches.validator_changed(fetch_id, owner, result['etag'])
            delivered = len(result['body'])
            declared = result['declared_length'] if result['declared_length'] is not None else delivered
            # accept_full 会在 delivered != declared 时按 fetch_truncated 分类拒绝。
            return fetches.accept_full(fetch_id, owner, result['etag'], declared, result['body'])
        if status != 206:
            fail('fetch_http', 'Unexpected resume response status', status=status)
        if session['etag'] is not None and result['etag'] != session['etag']:
            return fetches.validator_changed(fetch_id, owner, result['etag'])
        session = fetches.accept_range(fetch_id, owner, result['etag'], result['content_range'], result['body'], start, end)
        if session['state'] == 'verified':
            return session
        if session['confirmed_bytes'] <= before and attempt == max_requests - 1:
            fail('fetch_request_limit', 'Fetch made no progress within the request budget', max_requests=max_requests)
    # 预算耗尽但仍有进展：返回当前接收状态，调用方可在新的 run 中从缺口继续。
    return fetches.get(fetch_id)
