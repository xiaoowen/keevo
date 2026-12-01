# 测试用私钥

只用于 `keevo-ssh` 的单元测试，不对应任何真实账户。由下面的命令生成（2026-11-19），口令都是 `correct horse`：

| 文件 | 命令 |
|---|---|
| `ed25519-aes256-ctr` | `ssh-keygen -t ed25519 -N 'correct horse' -C enc256@keevo` |
| `ed25519-aes128-ctr` | 同上，另加 `-Z aes128-ctr`，注释 `enc128@keevo` |
| `ed25519-aes192-ctr` | 同上，另加 `-Z aes192-ctr`，注释 `enc192@keevo` |
| `ed25519-aes256-gcm` | 同上，另加 `-Z aes256-gcm@openssh.com`（不支持的加密方式） |
| `rsa-aes256-ctr`、`.pub` | `ssh-keygen -t rsa -b 2048 -N 'correct horse'`（不支持的算法；公钥供 `keevo-core` 的过时密钥检查使用） |
| `rsa-legacy-encrypted.pem` | `ssh-keygen -t rsa -b 2048 -N 'correct horse' -m PEM`（旧式加密的 PEM） |
| `ec.pem` | `ssh-keygen -t ecdsa -b 256 -N '' -m PEM`（SEC1 PEM，不支持的算法） |
| `ed25519-pkcs8.pem` | `openssl genpkey -algorithm ed25519`（未加密的 PKCS#8） |
| `ecdsa-p256`、`.pub` | `ssh-keygen -t ecdsa -b 256 -N '' -C ecdsa@keevo`（2026-12-01） |
| `ecdsa-p256-aes256-ctr` | `ssh-keygen -t ecdsa -b 256 -N 'correct horse' -C ecdsa-enc@keevo` |
| `rsa-3072`、`.pub` | `ssh-keygen -t rsa -b 3072 -N '' -C rsa@keevo` |
| `ecdsa-p384` | `ssh-keygen -t ecdsa -b 384 -N '' -C p384@keevo`（不支持的曲线） |
| `rsa-1024` | `ssh-keygen -t rsa -b 1024 -N '' -C small@keevo`（短于 2048 位，不接受） |

2026-12-01 起支持 ECDSA P-256 与 RSA：`rsa-aes256-ctr` 用口令解开后可以使用；`ec.pem` 与未加密的 RSA PEM 说明转换为 OpenSSH 格式的方法。以上由 OpenSSH 10.2p1 生成。
