# SM2-PSI 命令行使用指南

给定两份 CSV，`sm2_psi` 按指定列求交。只有客户端输出结果，默认保留客户端原始行及其顺序。

## 1. 一键运行示例

在 macOS 或 Linux 上准备 C 编译器、CMake 3.18 以上版本、GmSSL 3.3 和 Bash。以下命令都从项目根目录运行。

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
tests/psi_demo.sh build/sm2_psi
```

[psi_demo.sh](tests/psi_demo.sh) 在临时目录生成密钥和证书，启动本机服务端，等待端口就绪，再启动客户端。脚本核对结果并将下面三行写到标准输出，退出时清理临时文件。

```csv
record_id,customer_id,amount,channel
2001,1004,260,Mobile
2003,1002,480,Branch
```

两份文件的 `customer_id` 在不同列。服务端读取 [server.csv](tests/server.csv) 第 1 列，客户端读取 [client.csv](tests/client.csv) 第 2 列。客户号 `1004` 和 `1002` 在双方都出现，所以客户端输出对应的两行。

可指定 `gmssl` 路径，并将结果保存为文件。

```bash
tests/psi_demo.sh build/sm2_psi "$(command -v gmssl)" > intersection.csv
```

## 2. 手动生成测试密钥和证书

已有证书和私钥时可跳到第 3 步，替换路径、口令和服务端域名。下面演示 [test_certs.sh](tests/test_certs.sh) 中的 GmSSL 命令。固定口令仅供本机测试，证书有效期为两天。请在新目录中生成，避免覆盖已有密钥。

在终端 A 生成 CA、服务端和客户端的 SM2 私钥，并创建自签名 CA 证书。

```bash
export SM2_PSI_KEY_PASSWORD=sm2-psi-demo
(
  set -e
  umask 077
  mkdir build/test-certs
  cd build/test-certs
  for party in ca server client; do
    gmssl sm2keygen -pass "$SM2_PSI_KEY_PASSWORD" -out "$party.key"
  done
  gmssl certgen -CN 'SM2 PSI Demo CA' -days 2 -ca -key_usage keyCertSign \
    -key ca.key -pass "$SM2_PSI_KEY_PASSWORD" -out ca.pem
)
```

继续在终端 A 创建证书请求并签发证书。服务端证书中的 `localhost` 要与客户端的 `-server_name` 一致。

```bash
(
  set -e
  umask 077
  cd build/test-certs
  gmssl reqgen -CN localhost -key server.key \
    -pass "$SM2_PSI_KEY_PASSWORD" -out server.csr
  gmssl reqgen -CN psi-client -key client.key \
    -pass "$SM2_PSI_KEY_PASSWORD" -out client.csr
  gmssl reqsign -in server.csr -days 2 -cacert ca.pem -key ca.key \
    -pass "$SM2_PSI_KEY_PASSWORD" -key_usage digitalSignature \
    -ext_key_usage serverAuth -subject_dns_name localhost -out server.pem
  gmssl reqsign -in client.csr -days 2 -cacert ca.pem -key ca.key \
    -pass "$SM2_PSI_KEY_PASSWORD" -key_usage digitalSignature \
    -ext_key_usage clientAuth -out client.pem
)
```

运行时双方各自使用 `ca.pem`、自己的证书和私钥。`ca.key` 仅用于签发证书，勿分发给双方。

## 3. 分别运行服务端和客户端

终端 A 启动服务端。每次启动只接受一个客户端，下一次求交前需重新启动服务端。

```bash
export SM2_PSI_KEY_PASSWORD=sm2-psi-demo
d=build/test-certs
build/sm2_psi server -host 127.0.0.1 -port 9443 \
  -ca "$d/ca.pem" -cert "$d/server.pem" -key "$d/server.key" \
  -in tests/server.csv -header -column 1
```

终端 B 在项目根目录运行客户端。`-out -` 将匹配行写到标准输出，改为 `-out intersection.csv` 即可保存到文件。

```bash
export SM2_PSI_KEY_PASSWORD=sm2-psi-demo
d=build/test-certs
build/sm2_psi client -host 127.0.0.1 -port 9443 -server_name localhost \
  -ca "$d/ca.pem" -cert "$d/client.pem" -key "$d/client.key" \
  -in tests/client.csv -header -column 2 -format rows -out -
```

| 参数 | 用法 |
| --- | --- |
| `-in FILE` | 指定输入文件，`-in -` 从标准输入读取 |
| `-column N` | CSV 列号从 1 开始，默认 1。0 表示按整行文本匹配，逗号也属于键 |
| `-header` | 跳过首行表头。`rows` 模式保留客户端表头 |
| `-normalize MODE` | 双方使用相同规则。`none` 原样匹配，`trim` 去掉首尾 ASCII 空白，`lower` 再将 ASCII 字母转为小写，`number` 规范化带符号十进制整数，例如 `0001` 与 `1` 匹配 |
| `-format MODE` | 客户端用 `rows` 输出匹配原始行，用 `index` 或 `key` 输出全部记录的零基索引或原始键以及匹配状态 |
| `-threads N` | 每端独立设置，默认 1。多线程需要启用 OpenMP |
| `-verbose` | 将调试信息写到标准错误 |

## 4. 生成百万行数据

```bash
tests/generate_1m.sh
wc -l tests/server_1m.csv tests/client_1m.csv
```

脚本每次会重新生成两份无表头的单列文件。服务端键为 1000000–1999999，客户端键为 1500000–2499999。复用第 3 步命令，将两端从 `-in` 开始的参数分别替换为以下内容，去掉 `-header`。

```bash
# 服务端
-in tests/server_1m.csv -column 0

# 客户端
-in tests/client_1m.csv -column 0 -format rows -out intersection.csv
```

运行 `wc -l intersection.csv` 应得到 500000 行，首行为 1500000，末行为 1999999。

## 5. 自动测试与计时

```bash
ctest --test-dir build --output-on-failure
```

CTest 调用 [tls_test.sh](tests/tls_test.sh) 运行集成测试。需要 Bash 和 `gmssl`，无需 Python。

如需多线程和计时，另建一个目录编译。macOS 使用 Apple Clang 时先安装 `libomp`，必要时在配置命令中追加 `-DCMAKE_PREFIX_PATH="$(brew --prefix libomp)"`。

```bash
cmake -S . -B build-omp -DCMAKE_BUILD_TYPE=Release \
  -DSM2_PSI_ENABLE_OPENMP=ON -DSM2_PSI_ENABLE_TIMING=ON
cmake --build build-omp -j
ctest --test-dir build-omp --output-on-failure
```

将第 3 步的可执行文件换成 `build-omp/sm2_psi`，在两端命令中分别加上 `-threads 4`。计时结果以 `psi_timing` 开头，写入标准错误，不影响 CSV 输出。

### 大规模任务的超时参数

客户端可用 `-connect_timeout 10` 限制 TCP 连接建立时间。双方可用 `-io_timeout 1800` 限制每次 TLS 操作，用 `-session_timeout 7200` 限制连接建立后的会话时间。单位为秒，省略时不设限。会话在网络操作和本地计算批次之间检查期限，无法中断阻塞的输入文件读取。集合规模差异较大时，接收方可能在等待对方计算，应为慢端预留时间。

双方默认检查对端提供的规范化规则。使用 `-strict_normalize` 可拒绝未声明规则的旧端。规范化后相同的键仅传一次，线上顺序随机，客户端按原始顺序输出全部命中行。

### 资源上限

默认每端最多 1600 万行，64 位系统可显式指定更高上限，例如 `-max_items 30000000`。上限不会预先分配内存。按需设置以下字节配额，省略则不限制该项。

- `-max_key` 限制原始和规范化后的键，`-max_row` 限制单条记录。
- `-max_input` 统计含表头的记录内容，不计记录分隔符。C 接口直接输入时累计原始键字节数。
- `-max_temp` 限制会话临时文件的总数据量。服务端包括客户端双盲值。
- `-max_table` 限制匹配表，包含扩容时同时存在的两张表。去重摘要和行号映射另占内存，应配合 `-max_items` 使用。

命令行根据 `-format` 自动决定保留哪些明文数据。`index` 不保存原始记录，`key` 只保存键，`rows` 只保存原始行。后两种模式使用系统临时文件，应选择受保护的临时目录。

### 广域网窗口

两端可分别指定 `-window 32`，范围 1～64，默认 32。双方采用较小值，`-verbose` 打印协商结果。每批最多 492 个点，32 批约 0.52MB。旧端没有声明窗口时按单批交互。仅在双方均支持时使用多批窗口。每端可用 `-window 1` 复测单批基线。


客户端可查询发送缓冲区余量时，两端协商使用滑动窗口。客户端收到一批即可补发一批，发送空间紧张时先读取回包。服务端每接收一批先回发再计算。用 `-verbose` 查看 `PSI sliding = 1`。无法查询余量或对端只支持整窗时，采用整窗交替收发。窗口为上限，实际在途批次还受 TCP 背压和剩余数据量限制。

### 复现百兆链路测试

在 macOS 或 Linux 上使用启用 OpenMP 和计时的 Release 构建，确保 `gmssl` 和 `cc` 位于 PATH 中。

```bash
ITEMS=1000000 THREADS=4 RTTS="0 20 50" WINDOWS="1 32" tests/benchmark_wan.sh build-omp/sm2_psi
```

脚本生成两端输入和临时证书，在回环地址启动限速中继，每个方向按 100Mbps 计算 TLS 字节的发送时间，并分别加入一半的目标 RTT（毫秒）。每轮用 `cmp` 核对客户端全部命中行。输出的 `real` 为客户端进程墙钟秒数，`peak_rss_mib` 为其峰值常驻内存。该模型不模拟物理链路的丢包、拥塞控制或 TCP/IP 头部开销。默认 100 万行，按需将 ITEMS 调整为 10000000 或更大。生成的文件会自动清理。

### 回归旧版本

保留原版 `ca8e3d3` 的可执行文件后，运行以下命令。脚本在两个方向验证默认模式的回退、重复行保留，以及严格模式对缺少规则标识的旧端的拒绝。

```bash
tests/compatibility.sh build/sm2_psi /path/to/legacy/sm2_psi
```

`UNIQUE` 指定每端不同键的数量，默认等于 `ITEMS`。下面的命令每端生成 1000 万行，10 万个不同键各重复 100 次，预期输出 500 万行。此测试重点验证重复数据的资源占用和输出顺序。测试 1000 万个不同键时去掉 `UNIQUE`。

```bash
ITEMS=10000000 UNIQUE=100000 THREADS=4 RTTS=20 WINDOWS=32 tests/benchmark_wan.sh build-omp/sm2_psi
```

计时开启时，`input_ns` 包含读入、规范化和 SM3 摘要计算。`run_ns` 包含去重和随机排列（`prepare_set_ns`）、协商、首次盲化（`first_phase_ns`）、网络交换、二次盲化和关闭。单项密码操作的时间跨线程累计，不要直接相加作为墙钟时间。`local_items` 为本端输入行数，`unique_items` 为去重后键数，`peer_items` 为收到的对方键数，`matched_items` 为客户端命中行数。`temp_bytes` 统计临时文件数据字节，不计文件系统元数据。
