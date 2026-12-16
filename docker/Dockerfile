FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        asterisk \
        mosquitto \
        mosquitto-clients \
        openssh-server \
        sudo \
        python3 \
        tcpdump \
        procps \
        iproute2 \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /var/lib/mosquitto-shiptoshore /var/log/shiptoshore /run/shiptoshore

COPY docker/rtp-shiptoshore.conf /etc/asterisk/rtp.conf
COPY docker/modules-shiptoshore.conf /etc/asterisk/modules.conf
COPY docker/mosquitto-shiptoshore.conf /etc/mosquitto/conf.d/shiptoshore.conf
COPY docker/sshd-shiptoshore.conf /etc/ssh/sshd_config.d/90-shiptoshore.conf
COPY docker/wordlist-shiptoshore.txt /opt/wordlist-shiptoshore.txt
COPY docker/shiptoshore_watch.py /opt/shiptoshore_watch.py
COPY docker/generate_flags.py /opt/generate_flags.py
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh /opt/shiptoshore_watch.py

EXPOSE 22 5060/udp 1883 10000-10020/udp

ENTRYPOINT ["/opt/entrypoint.sh"]
