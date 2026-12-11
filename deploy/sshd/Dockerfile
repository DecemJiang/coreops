# 文件名: Dockerfile
# 描述: 冒烟测试用 SSH 服务容器，提供固定账号 e2e/e2e-pass 与 2222 端口
# 作者: 江超欢
# 创建日期: 2026-12-11
FROM alpine:3.20
RUN apk add --no-cache openssh \
 && ssh-keygen -A \
 && adduser -D -s /bin/sh e2e \
 && echo 'e2e:e2e-pass' | chpasswd \
 && mkdir -p /run/sshd
COPY sshd_config /etc/ssh/sshd_config
EXPOSE 2222
CMD ["/usr/sbin/sshd", "-D", "-e", "-f", "/etc/ssh/sshd_config"]
