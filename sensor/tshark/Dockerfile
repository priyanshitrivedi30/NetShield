FROM ubuntu:22.04
ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    tshark \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /captures && chmod 777 /captures

COPY capture.sh /capture.sh
RUN chmod +x /capture.sh

ENTRYPOINT ["/capture.sh"]
