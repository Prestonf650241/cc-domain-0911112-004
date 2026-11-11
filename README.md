# sealvault 数据接入工作台

保留现有领域校验、持久化与操作入口。Python 3.11 标准库和 SQLite；运行时无需下载依赖。测试覆盖已有领域行为、错误路径和恢复。本地联调材料不会自动采集到业务库。

## 本地运行

    python3 -m compileall -q sealvault
    python3 -m unittest discover -s tests -v
    python3 -m sealvault replay fixtures/sealing.json
    python3 -m synthetic_exchange.smoke

## 容器运行

    docker build -t local/sealvault .
    docker run --rm --network none local/sealvault

构建时准备基础镜像，正式运行不下载。run_checks.sh 是完整的测试、编译检查及实际产品演示入口，正常在 90 秒内结束。每次演示使用临时数据或内存库，不改写源样本。

## 采集联调

GET /attachment 支持字节 Range 与 If-Range。expected_sha256 是整个合成附件摘要。/changing 的第二次请求代表远端实体换版，/truncated 的长度声明大于实际发送。

    python3 -m synthetic_exchange.server --port 8765

### 断点续传采集

`sealvault.transfer.fetches.Fetches` 把一次采集绑定到案件、逻辑路径与期望整文件摘要，记录远端强 ETag、声明总长与逐段确认区间；`sealvault.transfer.fetcher` 只用标准库按 Range 续传。关键约束：

- 首个 206 从字节 0 锚定强验证器与总长；弱 `W/` ETag 直接拒绝，不写入任何字节。
- 206 的 Content-Range 起点必须精确吻合请求区间，终点允许向文件尾收敛；正文短于声明即按 `fetch_truncated` 分类。
- 200 整体回退（服务器忽略 Range 或 If-Range 失配）一律丢弃旧确认区间从头重建，绝不接在旧字节后面；ETag 变化按 `fetch_validator_changed` 拒绝。
- 416、截短、验证器变化、摘要不符是互相独立的错误分类。整件摘要通过前对象不进入对象库。
- 同一附件的多个采集会话各自维护确认区间，互不覆盖；取消或过期会释放暂存空间。
- 附加回案件时再次检查交接权限与 revision：案件已封存或版本改变时保留已验证对象并记录 blocked 原因，不强行附加。

原有操作参数可通过 python3 -m sealvault --help 查询。
