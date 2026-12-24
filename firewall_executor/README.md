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

Henüz yapılmadı — bunun için lab ayakta, `firewall-executor` ayakta ve `FIREWALL_BACKEND`
yukarıdaki gibi ayarlıyken:

1. Saldırı testini çalıştır (ör. `attack.py brute`), panelde öneriyi onayla (ya da
   `AUTO_REMEDIATION_MODE=enforce`).
2. `docker exec <zeek konteyneri> iptables -L INPUT -n` ile `DROP ... ids-real-firewall-backend`
   kuralının eklendiğini doğrula.
3. Saldırı scriptini AYNI kaynaktan tekrar çalıştır; bağlantıların reddedildiğini/zaman aşımına
   uğradığını ve Zeek'in artık yeni bir pencere/olay üretmediğini gözlemle.
4. Onayı geri al (ya da TTL dolsun); kuralın `iptables -L` çıktısından kalktığını doğrula.

## Testler

```
cd firewall_executor && python3 -m unittest test_app.py -v
```

Docker'a hiç dokunmaz — `docker.from_env()` mock'lanır; HTTP katmanı gerçek bir soket üzerinden
(rastgele boş port) test edilir. Django tarafı: `backend/core/tests_firewall.py` (`RealFirewallBackend`,
`requests.post` mock'lanır) ve `backend/core/tests_checks_export.py` (`FirewallBackendChecksTests`).
