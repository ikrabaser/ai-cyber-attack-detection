# Zeek + iptables. Gerçek güvenlik duvarı arka ucu (firewall_executor) engeli bu konteynerde iptables
# ile uygular: Zeek hedefle aynı ağ alanını paylaştığı ve NET_ADMIN yetkisi olduğu için buraya eklenen
# kural hedefe gelen trafiği keser. Resmi zeek imajında iptables yok; yalnızca o eklenir.
ARG ZEEK_IMAGE=zeek/zeek:lts
FROM ${ZEEK_IMAGE}
RUN apt-get update \
    && apt-get install -y --no-install-recommends iptables \
    && rm -rf /var/lib/apt/lists/*
