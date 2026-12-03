FROM ubuntu:25.10

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        bash coreutils cron findutils iproute2 libcap2-bin passwd procps sudo \
    && rm -rf /var/lib/apt/lists/* \
    && touch /root/.bash_history

CMD ["sleep", "infinity"]
