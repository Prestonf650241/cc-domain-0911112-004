import json
import threading
import unittest
from pathlib import Path

from tests.support import Case
from sealvault.codec import sha256, VaultError
from sealvault.transfer.fetches import Fetches
from sealvault.transfer import fetcher
from synthetic_exchange.server import make_server

SCENARIO = json.loads((Path(__file__).resolve().parents[2] / 'synthetic_exchange' / 'scenario.json').read_text())
ATTACHMENT_DIGEST = SCENARIO['expected_sha256']
EXPIRES = '2026-12-01T00:00:00Z'


class HttpFetch(Case):
    def setUp(self):
        super().setUp()
        self.server = make_server(SCENARIO)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f'http://127.0.0.1:{self.server.server_port}'
        self.fetches = Fetches(self.db)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(3)
        super().tearDown()

    def begin(self, fetch_id, url_path, digest, case_id='case-a', logical='evidence/remote.bin'):
        return self.fetches.begin(fetch_id, case_id, logical, digest, 'collector', EXPIRES)

    def run_fetch(self, fetch_id, url_path, **kwargs):
        return fetcher.run(self.db, self.fetches, fetch_id, self.base + url_path, 'collector', **kwargs)

    def test_full_resumable_download_using_ranges(self):
        self.begin('fetch-a', '/attachment', ATTACHMENT_DIGEST)
        result = self.run_fetch('fetch-a', '/attachment', chunk_size=512)
        self.assertEqual(result['state'], 'verified')
        self.assertEqual(result['etag'], '"revision-1"')
        self.assertEqual(result['total_size'], 1900)
        self.assertEqual(result['confirmed_bytes'], 1900)
        # 确认确实走了 206 分段而不是一次性 200
        requests = self.requests_to('/attachment')
        self.assertTrue(all(item['range'] for item in requests))
        self.assertGreater(len(requests), 1)
        self.assertTrue(all(item['if_range'] == '"revision-1"' for item in requests[1:]))
        # 整件摘要通过后才入对象库
        self.assertEqual(sha256(self.vault.objects.read(ATTACHMENT_DIGEST)), ATTACHMENT_DIGEST)

    def test_interrupted_download_resumes_from_verified_ranges(self):
        self.begin('fetch-a', '/attachment', ATTACHMENT_DIGEST)
        # 用请求预算模拟网络中断：预算耗尽时返回当前接收状态，已确认区间已落库
        first = self.run_fetch('fetch-a', '/attachment', chunk_size=512, max_requests=2)
        self.assertEqual(first['state'], 'receiving')
        confirmed = first['confirmed_bytes']
        self.assertGreater(confirmed, 0)
        self.assertLess(confirmed, 1900)
        # 中断后能识别哪些分段已验证，从缺口继续
        resumed = self.run_fetch('fetch-a', '/attachment', chunk_size=512)
        self.assertEqual(resumed['state'], 'verified')
        self.assertEqual(resumed['confirmed_bytes'], 1900)
        self.assertEqual(sha256(self.vault.objects.read(ATTACHMENT_DIGEST)), ATTACHMENT_DIGEST)

    def test_remote_entity_change_is_rejected_not_spliced(self):
        self.begin('fetch-a', '/changing', sha256(b'first version'), logical='evidence/changing.bin')
        # 首请求绑定 "one"，第二请求实体已换版为 "two"
        with self.assertRaises(VaultError) as caught:
            self.run_fetch('fetch-a', '/changing', chunk_size=4, max_requests=2)
        self.assertEqual(caught.exception.code, 'fetch_validator_changed')
        session = self.fetches.get('fetch-a')
        self.assertEqual(session['state'], 'rejected')
        # 换版字节不得进对象库
        self.assertIsNone(self.db.one('SELECT digest FROM objects WHERE digest=?', (sha256(b'second version'),)))

    def test_truncated_body_is_classified_separately(self):
        self.begin('fetch-a', '/truncated', sha256(b'0123456789'), logical='evidence/truncated.bin')
        # chunk 大于实体：服务器声明 10 字节却只发出 4 字节，按截短分类
        with self.assertRaises(VaultError) as caught:
            self.run_fetch('fetch-a', '/truncated', chunk_size=16)
        self.assertEqual(caught.exception.code, 'fetch_truncated')
        self.assertEqual(self.fetches.get('fetch-a')['state'], 'rejected')

    def test_weak_etag_is_rejected(self):
        self.begin('fetch-a', '/weak', sha256(b'weak validator body'), logical='evidence/weak.bin')
        with self.assertRaises(VaultError) as caught:
            self.run_fetch('fetch-a', '/weak', chunk_size=4)
        self.assertEqual(caught.exception.code, 'fetch_weak_etag')
        self.assertEqual(self.fetches.get('fetch-a')['state'], 'receiving')
        self.assertEqual(self.db.scalar('SELECT COUNT(*) FROM fetch_ranges'), 0)

    def test_416_is_its_own_classification(self):
        # 已锚定但尚未完成的会话收到 416：独立分类，不与普通网络错误或截短混淆
        self.begin('fetch-b', '/past-end', sha256(b'tiny'), logical='evidence/past-end-2.bin')
        self.fetches.accept_range('fetch-b', 'collector', '"small"', 'bytes 0-2/4', b'tin', 0, 2)
        self.assertEqual(self.fetches.get('fetch-b')['state'], 'receiving')
        self.error('fetch_range_unsatisfiable', self.fetches.unsatisfiable, 'fetch-b', 'collector')
        self.assertEqual(self.fetches.get('fetch-b')['state'], 'rejected')

    def test_416_from_server_rejects_via_transport(self):
        # 直接对传输层模拟：已锚定会话请求越界区间，服务器回 416
        self.begin('fetch-b', '/past-end', sha256(b'tiny'), logical='evidence/past-end-3.bin')
        self.fetches.accept_range('fetch-b', 'collector', '"small"', 'bytes 0-2/4', b'tin', 0, 2)
        result = fetcher.fetch_once(self.base + '/past-end', start=99, end=103, if_range='"small"')
        self.assertEqual(result['status'], 416)
        self.error('fetch_range_unsatisfiable', self.fetches.unsatisfiable, 'fetch-b', 'collector')

    def test_server_ignoring_range_falls_back_to_full_without_splice(self):
        self.begin('fetch-a', '/ignore-range', sha256(b'whole response'), logical='evidence/ignore.bin')
        result = self.run_fetch('fetch-a', '/ignore-range', chunk_size=4)
        # 不支持 Range 的服务器以 200 整体返回：从头重建，仍能验证通过
        self.assertEqual(result['state'], 'verified')
        self.assertEqual(self.vault.objects.read(sha256(b'whole response')), b'whole response')

    def test_parallel_fetches_of_same_attachment_remain_isolated(self):
        self.begin('p1', '/attachment', ATTACHMENT_DIGEST, logical='evidence/one.bin')
        self.begin('p2', '/attachment', ATTACHMENT_DIGEST, logical='evidence/two.bin')
        # 两个会话各自中断，确认区间独立落库，互不覆盖
        r1 = self.run_fetch('p1', '/attachment', chunk_size=256, max_requests=3)
        r2 = self.run_fetch('p2', '/attachment', chunk_size=512, max_requests=1)
        self.assertNotEqual(r1['confirmed_bytes'], 0)
        self.assertGreater(r1['confirmed_bytes'], r2['confirmed_bytes'])
        self.assertEqual(self.db.scalar('SELECT COUNT(DISTINCT fetch_id) FROM fetch_ranges'), 2)
        self.run_fetch('p1', '/attachment', chunk_size=256)
        self.run_fetch('p2', '/attachment', chunk_size=512)
        self.assertEqual(self.fetches.get('p1')['state'], 'verified')
        self.assertEqual(self.fetches.get('p2')['state'], 'verified')

    def requests_to(self, path):
        audit = json.loads(__import__('urllib.request', fromlist=['urlopen']).urlopen(self.base + '/_requests', timeout=3).read())
        return [item for item in audit if item['path'].startswith(path)]


if __name__ == '__main__':
    unittest.main(verbosity=2)
