#!/bin/bash

# 기존 클라우드플레어 IP 규칙 삭제 (이름 태그 없으면 다 삭제하기 어려워서 reset 후 다시 추가 권장)
sudo ufw reset
sudo ufw default deny incoming
sudo ufw default allow outgoing

# 로컬 허용
sudo ufw allow from 127.0.0.1 to any port 80
sudo ufw allow from 127.0.0.1 to any port 443

# 클라우드플레어 IPv4 허용
for ip in $(curl -s https://www.cloudflare.com/ips-v4); do
  sudo ufw allow from $ip to any port 80
  sudo ufw allow from $ip to any port 443
done

# 클라우드플레어 IPv6 허용
for ip in $(curl -s https://www.cloudflare.com/ips-v6); do
  sudo ufw allow from $ip to any port 80
  sudo ufw allow from $ip to any port 443
done

sudo ufw enable
sudo ufw reload
