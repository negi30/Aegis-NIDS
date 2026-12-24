FROM python:3.12-slim
RUN apt-get update -qq && apt-get install -y -qq libpcap0.8 tcpdump iproute2 nmap hping3 curl openssh-server openssh-client sshpass dnsmasq dnsutils >/dev/null \
    && mkdir -p /run/sshd && useradd -m lab && echo lab:labpass | chpasswd
COPY requirements.txt .
RUN pip install -q --no-cache-dir -r requirements.txt
