# firewall_executor

Gerçek güvenlik duvarı arka ucunun (Faz E) yürütücüsü: `core/firewall.py:RealFirewallBackend`'in
HTTP ile konuştuğu, dar yetkili, tek-dosyalık (`app.py`) bir servis.

## Neden ayrı bir servis

Gerçek engelleme, lab'daki `zeek` konteynerinde (`lab/docker-compose.lab.yml`) iptables komutu
çalıştırmayı gerektiriyor — çünkü zeek, `network_mode: "service:target"` ile **target ile aynı ağ
alanını paylaşıyor** ve zaten `NET_ADMIN`/`NET_RAW` yetkisine sahip. Bunu yapmanın tek yolu
`docker exec`, o da `docker.sock`'a erişim gerektiriyor.

`docker.sock`'a erişimi olan bir konteyner, host üzerinde **fiilen root** demektir (istenen
volume/capability ile herhangi bir konteyner başlatılabilir). Bu yüzden bu erişimi Django/celery
konteynerlerine değil, yalnızca bu küçük servise veriyoruz; bu servis dışarıya SADECE iki komut
sunuyor (`/block-ip`, `/unblock-ip`), sabit bir hedef konteyner adına karşı, ayrıştırılmış bir IP
ile. Prensip, projenin ajan tasarımıyla aynı: salt okunur/dar yazma yüzeyi, geniş yetkinin kendisi
değil.

**Bu bir izolasyon garantisi değil, bir ödünleşimdir.** `docker.sock`'un kendisi zaten geniş bir
yetki; bu servis yalnızca onu *kullanma* yüzeyini daraltıyor. Rapor için sınırlılık notu: gerçek
bir üretim ortamında bu servis ayrı, daha kısıtlı bir host'ta ya da bir Docker/Kubernetes RBAC
sınırıyla çalıştırılırdı; bu lab'da tek host olduğu için o katman yok.

## Nasıl çalışır

1. `core/firewall.py:RealFirewallBackend.block_ip(ip, ttl)` → `POST /block-ip {"ip": ...}` (başlıkta
   paylaşılan `X-Firewall-Token`).
2. `app.py` tokenı sabit-zaman karşılaştırmayla doğrular (`hmac.compare_digest`); token boşsa veya
   yanlışsa her istek `401` ile reddedilir (fail-closed).
3. IP, `ipaddress` ile ayrıştırılır; ayrıştırılamayan hiçbir değer iptables'a ulaşmaz.
4. `FIREWALL_TARGET_CONTAINER` (varsayılan `siber-lab-zeek-1`) adlı konteynerde (ek kontrol: adı ya
   da image'i "zeek" içermeli) `docker exec iptables -I INPUT -s <ip> -j DROP -m comment --comment
   ids-real-firewall-backend` çalıştırılır. Kural zaten varsa tekrar eklenmez (idempotent).
5. `/unblock-ip` aynı kuralı `-D` ile kaldırır; kural yoksa `was_not_blocked` döner, hata vermez.

`isolate_host`/`release_host` aynı mekanizmayı kullanır (bu lab'da tek envanter cihazı `target`
zaten `PROTECTED_IPS` ile korunur, pratikte "izole edilecek host" saldırganın kendisidir).
`apply_config_fix`'in bu lab'da ağ düzeyinde bir karşılığı yok — desteklenmiyor, yalnızca loglanır.

## Çalıştırma

Varsayılan `docker compose up` ile BAŞLAMAZ (profil ile korunur, çünkü `docker.sock` erişimi
gündelik geliştirme için gereksiz bir risk). Açıkça başlatmak için, repo kökünden:

```
docker compose --profile lab-firewall up -d --build firewall-executor
```

Sonra `.env`'de:

```
FIREWALL_BACKEND=core.firewall.RealFirewallBackend
FIREWALL_EXECUTOR_TOKEN=<firewall-executor ile AYNI, uzun rastgele bir değer>
```

`manage.py check` (`core.checks.check_firewall_backend_config`) `FIREWALL_BACKEND` bu sınıfa
ayarlıyken `FIREWALL_EXECUTOR_TOKEN` boşsa uyarır/hata verir.

## Doğrulama (roadmap çıkış ölçütü: "engelden sonra trafiğin durduğu ölçülür")

**Yapıldı, 24 Aralık 2026:** aşağıdaki adımların hepsi lab'da geçti (sonuç tablosu: ana README,
"Doğrulananlar ve doğrulanmayanlar"). Hem doğrudan arka uçla hem de uçtan uca (Hydra → Zeek → sensör →
ajan önerisi → panelde onay → kural; panelden geri al → kural kalktı) denendi.

Ön koşul: lab'daki Zeek imajında `iptables` olmalı. Resmi `zeek/zeek` imajında yok; bu yüzden lab Zeek'i
`lab/zeek/Dockerfile` ile (resmi imaj + iptables) kurar. Kontrol: `docker exec siber-lab-zeek-1 iptables -L INPUT -n`.

Ölçüt Zeek değil, hedefin yanıtıdır: Zeek paketleri arayüzden (pcap) iptables'tan ÖNCE yakalar, bu yüzden
engelden sonra da saldırganın denemelerini görür, ama yanıtsız bağlantılar (`conn_state` = `S0`) olarak.

1. Engelden önce: `attacker` konteynerinden `nmap -Pn -p 22 10.77.0.10` → `open`.
2. Engeli uygula (panelde onayla ya da `enforce` kademesinde ajan kendisi uygular).
3. `docker exec siber-lab-zeek-1 iptables -L INPUT -n` → `DROP ... 10.77.0.20 ... ids-real-firewall-backend`.
4. Aynı `nmap` → `filtered`; `normal` (10.77.0.30) konteynerinden aynı tarama hâlâ `open` (yalnızca
   engellenen kaynak kesilir). Zeek'in `conn.log`'unda 10.77.0.20'nin yeni bağlantıları `S0`.
5. Engeli panelden geri al ya da TTL'in dolmasını bekle (`expire_actions`, dakikada bir); kural
   `iptables -L` çıktısından kalkar ve `nmap` yeniden `open` der.

## Testler

```
cd firewall_executor && python3 -m unittest test_app.py -v
```

Docker'a hiç dokunmaz — `docker.from_env()` mock'lanır; HTTP katmanı gerçek bir soket üzerinden
(rastgele boş port) test edilir. Django tarafı: `backend/core/tests_firewall.py` (`RealFirewallBackend`,
`requests.post` mock'lanır) ve `backend/core/tests_checks_export.py` (`FirewallBackendChecksTests`).
