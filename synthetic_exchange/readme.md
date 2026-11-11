# 本地协议服务

GET /attachment 支持字节 Range 与 If-Range。expected_sha256 是整个合成附件摘要。/changing 的第二次请求代表远端实体换版，/truncated 的长度声明大于实际发送。/weak 返回 W/ 弱验证器，/past-end 用于触发 416 越界区间，/ignore-range 忽略 Range 以 200 整体返回。

场景是响应脚本，不包含采集客户端。可以复制场景文件并改变响应次序、状态码或样本内容来联调。服务只监听 loopback，数据均为合成。

    python3 -m synthetic_exchange.server --port 8765
    python3 -m synthetic_exchange.smoke
