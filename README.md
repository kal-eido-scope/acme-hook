## acme-hook

轻量级、零第三方依赖的脚本，适用于 win-acme 等支持外部验证脚本的 ACME 客户端，用于自动化申请 SSL 证书，目前`dnspod.py`适配腾讯云。

仅需一个 Python 文件，无需安装任何腾讯云 SDK 或第三方库，支持版本
``python>=3.8``

## 特性

- 单文件部署，下载即用，DNS记录新增、删除二合一
- 仅使用 Python 标准库
- 支持腾讯云 API 3.0 和 TC3-HMAC-SHA256 签名
- 支持 DNS 记录多页查询
- 无状态运行，无需保存 RecordId
- 支持环境变量配置
- 支持自定义 DNS 等待生效时间及日志输出

## 环境要求

- Python 3.8+
- 腾讯云 DNSPod 托管域名
- 腾讯云 API SecretId 和 SecretKey

## 快速开始

1. 下载脚本
   下载 `dnspod.py` 并保存到任意目录。例如：
   ``C:\ACME\dnspod.py``
2. 配置凭据
   推荐使用环境变量：

```cmd
set TENCENTCLOUD_SECRET_ID=AKID12345
set TENCENTCLOUD_SECRET_KEY=ABCDEFGH
```

上述命令仅对当前 CMD 会话及其子进程生效。使用计划任务自动续期时，请为实际运行账户配置持久化环境变量。

也可以直接修改脚本顶部的配置：

```python
TENCENTCLOUD_SECRET_ID = "AKID12345"
TENCENTCLOUD_SECRET_KEY = "ABCDEFGH"
```

脚本内配置的非空值优先于环境变量。

建议对API_KEY使用独立子账号，并限制其操作权限。 **切勿将包含真实密钥的脚本提交到公开仓库**

3. 使用脚本
   创建 TXT 记录：

```bash
python dnspod.py add <domain> <value> <rrhost>
```

删除 TXT 记录：

```bash
python dnspod.py delete <domain> <value> <rrhost>
```

| 参数   | 必填 | 说明                                       |
| ------ | ---- | ------------------------------------------ |
| domain | 是   | DNSPod 托管域名                            |
| value  | 是   | ACME DNS-01 验证值，43 位 Base64URL 字符串 |
| rrhost | 是   | 相对主机记录                               |

主机记录示例：

| 申请证书的域名     | domain      | rrhost               |
| ------------------ | ----------- | -------------------- |
| example.com        | example.com | _acme-challenge      |
| *.example.com      | example.com | _acme-challenge      |
| www.example.com    | example.com | _acme-challenge.www  |
| *.test.example.com | example.com | _acme-challenge.test |

## 日志配置

默认只输出到控制台。将脚本顶部的 `LOG_FILE` 设为日志文件的完整路径即可启用文件日志，留空则关闭。请确保目录已存在，且运行账户有写入权限。

```python
LOG_CONSOLE = True
LOG_FILE = r"C:\ACME\dns.log"
```

## 其他参数

```python
DNS_PROPAGATION_WAIT_SECONDS = 60 * 3
```

DNSPod API 返回成功后，DNS 记录可能仍需一定时间才能生效。脚本默认等待 180 秒，设置为 0 可关闭等待，但可能导致 DNS 验证失败。

## 配合 win-acme 使用

在 win-acme 中选择 DNS-01 的 Script 验证方式，创建和删除共用同一个程序。

| 设置     | 示例                                                         |
| -------- | ------------------------------------------------------------ |
| 程序路径 | `C:\Python312\python.exe`                                  |
| 创建参数 | `"C:\ACME\dnspod.py" add {ZoneName} {Token} {NodeName}`    |
| 删除参数 | `"C:\ACME\dnspod.py" delete {ZoneName} {Token} {NodeName}` |

win-acme 目前只对 `.ps1` 自动指定解释器。当直接传入 `.py` 时，wacs 不会从 PATH 查找 Python。不过只需将 `--dnsscript` 指向 Python 3 解释器的完整路径即可，无需额外批处理文件，详下。

### Windows CMD 示例

以下示例使用不含空格的路径名。请按实际安装位置修改路径和域名。

```cmd
wacs.exe --source manual --host example.com,*.example.com ^
  --validationmode dns-01 --validation script ^
  --dnsscript "C:\Python312\python.exe" ^
  --dnscreatescriptarguments "C:\ACME\dnspod.py add {ZoneName} {Token} {NodeName}" ^
  --dnsdeletescriptarguments "C:\ACME\dnspod.py delete {ZoneName} {Token} {NodeName}"
```

win-acme 会将 `{ZoneName}`、`{NodeName}` 和 `{Token}` 分别替换为注册域名、相对记录名和 TXT 验证值。若子域独立托管，请核对 DNSPod 中的实际区域和相对记录名。详见 [win-acme官方文档](https://www.win-acme.com/reference/plugins/validation/dns/script)。

计划任务的运行账户可能与当前登录账户不同。请确保该账户能运行指定的 Python、读取脚本和凭据，并在启用文件日志时写入日志目录。
