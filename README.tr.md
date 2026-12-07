# fail2bancaption

🇬🇧 **English:** [README.md](README.md)

> [!WARNING]
> **Bu betik henüz gerçek bir sistemde ÇALIŞTIRILMADI.**
>
> Güncel sürüm (v1.2.0) yalnızca yazıldı ve kodu gözden geçirildi. Paket
> kurulumu, servislerin yeniden başlatılması, SSH IPv6 değişikliği ve geri alma
> adımlarının hiçbiri **test edilmedi**. (Daha eski bir sürüm, v1.0, tek bir
> Ubuntu 24.04 sunucuda `--dry-run` ile çalıştırıldı ve ürettiği fail2ban
> yapılandırması `fail2ban-client -t` testinden geçti.)
>
> **Kullanmadan önce:**
> 1. **Her zaman önce `--dry-run` ile çalıştırın** ve ne yapacağını okuyun.
> 2. Önce silinebilecek bir sanal makinede deneyin. Ya da SSH bozulursa
>    sağlayıcınızın web konsolundan (VNC/KVM) girebileceğiniz bir sunucuda
>    deneyin.
> 3. Betik çalışırken mevcut SSH oturumunuzu kapatmayın. İlk oturumu
>    kapatmadan önce **ikinci** bir oturum açıp hâlâ giriş yapabildiğinizi
>    doğrulayın.
>
> Kullanım riski size aittir.

---

**fail2ban**'ı, **SSH**'ye yönelik şifre deneme saldırılarına karşı kuran
etkileşimli bir kurulum sihirbazı. Tekrar eden saldırganların yasak süresi
uzar. Seçtiğiniz operatörlerin IP blokları muaf tutulduğu için kendinizi
kilitlemezsiniz. İsterseniz SSH yalnızca IPv4 üzerinden çalışacak şekilde
ayarlanabilir.

Aynı betiğin iki sürümü var. Aralarındaki tek fark arayüz dili:

| Dosya | Arayüz dili |
|---|---|
| **`ssh-guard-kur.sh`** | Türkçe |
| `ssh-guard.sh` | İngilizce |

İkisi de aynı ayar dosyalarını yazar. Biriyle kurduğunuzu diğeriyle
kaldırabilirsiniz.

## İçindekiler

- [Ne yapar](#ne-yapar)
- [Hızlı başlangıç](#hızlı-başlangıç)
- [Hazır kural setleri](#hazır-kural-setleri)
- [Operatör muafiyeti](#operatör-muafiyeti)
- [İsteğe bağlı: SSH'yi yalnızca IPv4'e indirme](#i̇steğe-bağlı-sshyi-yalnızca-ipv4e-indirme)
- [Sihirbaz adımları](#sihirbaz-adımları)
- [Komut satırı seçenekleri](#komut-satırı-seçenekleri)
- [Oluşturduğu ve değiştirdiği dosyalar](#oluşturduğu-ve-değiştirdiği-dosyalar)
- [Güvenlik önlemleri](#güvenlik-önlemleri)
- [Kaldırma](#kaldırma)
- [Kendinizi kilitlerseniz](#kendinizi-kilitlerseniz)
- [Desteklenen platformlar](#desteklenen-platformlar)
- [Bilinen sınırlamalar](#bilinen-sınırlamalar)
- [Operatör listelerini düzenleme](#operatör-listelerini-düzenleme)

## Ne yapar

- fail2ban kurulu değilse sistemin paket yöneticisiyle kurar. RHEL ailesinde
  EPEL deposunu da açar.
- Şunları kendisi algılar: SSH portları, SSH kayıtlarının nereden okunacağı
  (systemd journal ya da log dosyası), güvenlik duvarı (firewalld / nftables /
  iptables) ve fail2ban sürümü.
- Kendi jail dosyasını yazar. Mevcut `jail.conf` / `jail.local` dosyalarınızı
  değiştirmez.
- **Artan yasak süresi:** İlk ihlalde normal yasak verilir. Yasağı bittikten
  sonra tekrar deneyen IP çok daha uzun süre yasaklanır.
- **Operatör muafiyeti:** Seçtiğiniz operatörlerin IP blokları hiç
  yasaklanmaz. Böylece evden ya da mobil hattan birkaç kez yanlış şifre
  girdiğinizde sunucuya erişiminizi kaybetmezsiniz.
- İsterseniz başka operatörlerin güncel IPv4 ve IPv6 bloklarını AS numarasıyla
  RIPE'tan çeker.
- İsterseniz SSH'yi yalnızca IPv4 üzerinden çalışacak şekilde ayarlar. Bu
  değişiklik doğrulanır, sorun çıkarsa otomatik geri alınır.
- Kuru çalıştırma (`--dry-run`), yedekleme, geri alma ve kaldırma özellikleri
  vardır.

## Hızlı başlangıç

```bash
# 1. İndirin
curl -fsSLO https://raw.githubusercontent.com/snipeTR/fail2bancaption/main/ssh-guard-kur.sh

# 2. İçini okuyun
less ssh-guard-kur.sh

# 3. Kuru çalıştırma: algılanan sistemi, özeti ve yazılacak dosyaları gösterir. Hiçbir şeyi değiştirmez.
sudo bash ssh-guard-kur.sh --dry-run

# 4. Kurulum (etkileşimli sihirbaz)
sudo bash ssh-guard-kur.sh
```

Soru sormadan kurulum örneği:

```bash
sudo bash ssh-guard-kur.sh -y --preset=sert --groups=ttnet,turkcell
```

## Hazır kural setleri

| Set | Hatalı deneme | Sayım süresi | İlk yasak | Tekrar eden IP | sshd filtre modu |
|---|---|---|---|---|---|
| **`sert`** (**varsayılan**) | 4 | 1 saat | 1 hafta | ~99 ay (~8,3 yıl) | `aggressive` |
| `yumusak` | 5 | 15 dakika | 1 saat | 7 gün | `normal` |
| özel | sizin değeriniz | sizin değeriniz | sizin değeriniz | sizin değeriniz | sizin seçiminiz |

İki betik de hem Türkçe (`sert`, `yumusak`) hem İngilizce (`strict`, `soft`)
adları kabul eder.

- **`aggressive` mod:** Yanlış şifrelerin yanında yarıda kesilen bağlantıları
  ve geçersiz el sıkışmalarını da hata sayar. Botlar daha hızlı yakalanır.
- **Tekrar yasağı nasıl çalışır:** fail2ban 0.11 ve üstünde iki ayar
  kullanılır: `bantime.increment = true` ve `bantime.multipliers = 1 N`. Burada
  `N = yukarı_yuvarla(tekrar yasağı / ilk yasak)`; sert sette N = 431. İlk
  yasak `bantime × 1`, sonraki her yasak `bantime × N` olur. Bu yöntem, elle
  yazılmış eşdeğer bir ayarla canlı bir sunucuda doğrulandı.
- **Yasak geçmişi:** fail2ban geçmiş yasakları yalnızca `dbpurgeage` süresince
  hatırlar; varsayılanı 1 gündür. Betik bu süreyi "tekrar yasağı + 30 gün"
  olarak yükseltir. Bu yapılmazsa tekrar yasağı hiç devreye girmez.
- **fail2ban 0.11'den eskiyse:** Artan yasak desteği yoktur. Betik bunun
  yerine `recidive` jail'ini ekler.

## Operatör muafiyeti

### Hazır listeler (IPv4)

| Kimlik | Etiket | Blok | IPv4 adresi |
|---|---|---|---|
| `ttnet` | Türk Telekom / TTNET (sabit hat) | 9 | ~7,4 milyon |
| `turkcell` | Turkcell (mobil) | 6 | ~1,4 milyon |
| `vodafone` | Vodafone (mobil) | 6 | ~460 bin |
| `ttmobil` | Türk Telekom (mobil) | 7 | ~1,1 milyon |

Dördü de varsayılan olarak seçilidir. Listeler arasında iç içe geçen bloklar
birleştirilir. Dördü birlikte 26 blok ve yaklaşık 10 milyon adres eder.

> [!CAUTION]
> **Veri doğruluğu: Bu listelere güvenmeden önce kontrol edin.**
> - **Etiketler:** Üç mobil liste operatör adı olmadan verilmişti. Turkcell,
>   Vodafone ve TT Mobil adları listelerin sırasına göre konuldu ve
>   doğrulanmadı.
> - **Blok sahipleri:** Kısmi bir RIPE kontrolünde iki uyumsuzluk görüldü.
>   `185.85.184.0/22` başka bir şirkete (Netavo) ait. "TT Mobil" listesindeki
>   `31.145.0.0/16`, `31.206.0.0/16`, `46.221.0.0/18` ve `212.15.0.0/19` ise
>   Vodafone Net'in sabit hat blokları.
> - **Etkisi:** Listede fazladan blok olması yalnızca muafiyeti genişletir.
>   Eksik blok olması daha tehlikelidir: muaf olduğunuzu sanırken
>   yasaklanabilirsiniz.

### RIPE'tan çekilen bloklar (IPv4 + IPv6)

Sihirbazda ya da `--asn=` seçeneğiyle operatörleri AS numarasıyla muaf
tutabilirsiniz. Bu operatörlerin **güncel** IPv4 ve IPv6 blokları kurulum
sırasında `stat.ripe.net` adresinden indirilir. RIPE'a yalnızca AS numarası
gönderilir.

| Hazır seçenek | AS numarası |
|---|---|
| Turkcell Superonline (sabit hat) | 34984 |
| TurkNet (sabit hat) | 12735 |
| Vodafone Net (sabit hat) | 15924 |

Listede olmayan bir AS numarasını da yazabilirsiniz. Örneğin `9121` yazarsanız
TTNET'in IPv6 blokları da gelir. **34984 ve 12735 numaraları eklenirken
RIPE'ta doğrulanmadı.**

RIPE'a ulaşılamazsa sihirbaz bunu hemen söyler. Tekrar deneyebilir ya da o
operatörler olmadan devam edebilirsiniz.

### Kendi IP'niz

Betik bağlandığınız IP'yi algılar. Bu IP muaf listede değilse sizi uyarır ve
eklemeyi önerir. IPv6 ile bağlıysanız tek adres yerine **/64 bloğunuzu**
önerir, çünkü IPv6 gizlilik adresleri sık değişir.

## İsteğe bağlı: SSH'yi yalnızca IPv4'e indirme

Bu seçeneği seçerseniz betik IPv6 üzerinden SSH girişini kapatır:

1. `AddressFamily inet` ayarını yazar:
   - `sshd_config` dosyanız `sshd_config.d` klasörünü okuyorsa
     (`Include` satırı varsa), `/etc/ssh/sshd_config.d/00-ssh-guard-ipv4.conf`
     dosyasına yazar. sshd'de ilk okunan değer geçerli olduğu için dosya
     adı `00-` ile başlar.
   - `Include` satırı yoksa `/etc/ssh/sshd_config` dosyasının **en başına**
     yazar.
2. **systemd socket activation** kullanan sistemlerde (örneğin Ubuntu 22.10 ve
   sonrası) 22 numaralı portu sshd değil `ssh.socket` dinler. Bu yüzden betik
   ayrıca `ssh.socket` için bir ayar dosyası yazar.
3. Ayarı `sshd -t` ile test eder. Geçerli değerin gerçekten `inet` olduğunu
   `sshd -T` ile kontrol eder. Bu kontrollerden biri başarısız olursa hiçbir
   şey uygulanmaz.
4. SSH'yi yeniden yükler ve dinlediği adresleri 15 saniye boyunca izler:
   - **SSH IPv4'te dinlemiyorsa:** değişiklik otomatik geri alınır.
   - **IPv6 dinleyicisi hâlâ açıksa:** *Geri al* ya da *Bırak* seçeneği
     sunulur. `-y` modunda geri alınır.
5. Açık oturumlar bundan etkilenmez.

IPv6 ile bağlıysanız sihirbaz sizi uyarır. `-y` modunda bu durumda IPv6 adımı
hiç uygulanmaz.

## Sihirbaz adımları

1. **Hoş geldiniz:** Betiğin ne yapacağı ve algıladıkları: işletim sistemi,
   paket yöneticisi, init sistemi, fail2ban sürümü, SSH portu, SSH IPv6
   durumu, log kaynağı, güvenlik duvarı ve bağlı olduğunuz IP.
2. **Yasak kuralları:** Sert / Yumuşak / Özel.
3. **Hazır operatör listeleri:** Blok ve IP sayılarıyla işaretleme listesi.
4. **RIPE'tan ek operatörler:** AS numarasıyla.
5. **Ek muaf IP / bloklar:** İstediğiniz IPv4 ya da IPv6 adres veya blok.
6. **Kendi IP'nizin kontrolü:** Muaf değilse eklemeyi önerir.
7. **SSH IPv6:** Dokunma ya da kapat. Varsayılan cevap "Dokunma".
8. **Özet ve onay.**
9. **Kurulum:** İlerleme çubuğuyla, ardından sonuç ekranı.

Arayüz için önce `whiptail`, o yoksa `dialog` kullanılır. İkisi de yoksa düz
metin arayüzle çalışır.

## Komut satırı seçenekleri

| Seçenek | Açıklama |
|---|---|
| `--dry-run` | Her şeyi algılar ve gösterir (yazılacak dosyalar dahil). Hiçbir şeyi değiştirmez. |
| `--uninstall` | Betiğin eklediği her şeyi kaldırır. fail2ban paketi kurulu kalır. |
| `-y`, `--yes` | Soru sormadan kurar: varsayılanlar + verilen seçenekler. |
| `--preset=sert\|yumusak` | Hazır kural seti (varsayılan: `sert`). |
| `--maxretry=N` | Yasak için gereken hatalı deneme sayısı. |
| `--findtime=SÜRE` | Denemelerin sayıldığı süre. |
| `--bantime=SÜRE` | İlk yasak süresi. |
| `--repeat=SÜRE` | Tekrar eden IP için yasak süresi (örn. `7d`, `1mo`, `99mo`). |
| `--repeat-months=N` | `--repeat=Nmo` ile aynı. |
| `--mode=normal\|aggressive` | sshd filtre modu. |
| `--groups=a,b` | Hazır muaf listeler: `ttnet`, `turkcell`, `vodafone`, `ttmobil`, `all`, `none`. |
| `--ignore=IP,CIDR` | Ek muaf IP ya da bloklar (IPv4 veya IPv6). |
| `--asn=N,N` | Bu AS numaralarının bloklarını RIPE'tan çekip muaf tutar. |
| `--ipv6-off` | SSH'yi yalnızca IPv4'e indirir. |
| `--ipv6-keep` | SSH IPv6 ayarına dokunmaz (`-y` ile varsayılan). |
| `--text` | whiptail/dialog yerine düz metin arayüz kullanır. |
| `--no-gauge` | İlerleme çubuğu yerine düz metin ilerleme gösterir. |
| `-h`, `--help` | Yardım. |

**SÜRE biçimi:** `30m`, `1h`, `12h`, `1d`, `7d`, `1w`, `1mo`, `99mo` ya da
saniye cinsinden bir sayı. `--maxretry` gibi ayrı verilen seçenekler seçilen
hazır setin değerlerinin yerine geçer.

## Oluşturduğu ve değiştirdiği dosyalar

| Dosya | Ne zaman |
|---|---|
| `/etc/fail2ban/jail.d/zz-ssh-guard.local` | Her zaman. SSH jail'i. |
| `/etc/fail2ban/fail2ban.d/zz-ssh-guard.local` | Her zaman. `dbpurgeage` ayarı. |
| `/etc/ssh/sshd_config.d/00-ssh-guard-ipv4.conf` | SSH yalnızca IPv4 seçilirse, `sshd_config`'te bu klasör için `Include` satırı varsa. |
| `/etc/ssh/sshd_config` (en üstteki 2 satır) | SSH yalnızca IPv4 seçilirse, böyle bir `Include` satırı yoksa. |
| `/etc/systemd/system/ssh.socket.d/zz-ssh-guard-ipv4.conf` | SSH yalnızca IPv4 seçilirse ve sistem socket activation kullanıyorsa. |
| `/var/log/ssh-guard-kur.log` | Her çalıştırmanın günlüğü (İngilizce sürümde `ssh-guard.log`). |
| `/var/backups/ssh-guard/<zaman>/` | Yukarıdaki dosyaların yedekleri. |

Jail dosyası en son okunur. Bu yüzden içindeki `[sshd]` ayarları,
`jail.local` dosyanızdaki `[sshd]` bölümünün yerine geçer. `jail.local`
dosyanızın kendisi değiştirilmez.

## Güvenlik önlemleri

- **Kuru çalıştırma:** `--dry-run` hiçbir şey yazmaz; günlük dosyası bile
  oluşturmaz.
- **Doğrulanmış yedek:** Her dosya değiştirilmeden önce yedeklenir ve yedek
  `cksum` ile kontrol edilir. Bir yedek bile alınamazsa o adım hiçbir şeyi
  değiştirmez.
- **Kesin geri alma:** Betik her dosya için onu *yedeklediğini* mi yoksa
  *oluşturduğunu* mu kaydeder. Geri alırken yalnızca kendi oluşturduğu
  dosyaları siler. Dokunmadığı dosyalara hiç karışmaz. `sshd_config` hiçbir
  koşulda silinmez.
- **fail2ban ayar testi:** Ayarlar fail2ban yeniden başlatılmadan önce
  `fail2ban-client -t` ile test edilir. Test başarısız olursa eski dosyalar
  geri yüklenir.
- **SSH kontrolleri:** SSH'yi yalnızca IPv4'e indirme adımı önce `sshd -t` ve
  `sshd -T` ile, ardından SSH'nin gerçekten IPv4'te dinlediği kontrol edilerek
  doğrulanır. Sorun varsa geri alınır.
- **Ctrl+C:** Tamamlanmamış değişiklikler geri alınır. Neyin geri alındığı ve
  neyin kurulu kaldığı tek tek yazılır. fail2ban kısmı tamamlanmışsa bilinçli
  olarak kurulu bırakılır ve bu size söylenir.
- **IPv6 adımı başarısız olursa:** fail2ban zaten kurulmuşsa ayrı bir uyarı
  gösterilir: fail2ban çalışıyor, SSH ayarları değişmedi.

## Kaldırma

```bash
sudo bash ssh-guard-kur.sh --uninstall
```

Betiğin eklediği fail2ban ve SSH dosyalarını kaldırır ve servisleri yeniden
yükler. Silmeden önce dosyaların yedeğini alır. SSH satırları kaldırıldığında
`sshd -t` hata verirse, yani SSH ayarı geçersiz hale geliyorsa, SSH ayarları
önceki çalışan haline döndürülür ve sshd yeniden **yüklenmez**. fail2ban
paketinin kendisi kurulu kalır.

## Kendinizi kilitlerseniz

1. Sağlayıcınızın web konsolundan (VNC/KVM) sunucuya girin.
2. IP'nizin yasağını kaldırın:
   ```bash
   fail2ban-client set sshd unbanip <IP_ADRESINIZ>
   ```
   Ya da fail2ban'ı geçici olarak durdurun: `systemctl stop fail2ban`.
3. Yasaklı IP'leri bitiş tarihleriyle görmek için (fail2ban 0.11+):
   ```bash
   fail2ban-client get sshd banip --with-time
   ```

## Desteklenen platformlar

| Aile | Paket yöneticisi | Not |
|---|---|---|
| Debian, Ubuntu, Mint | `apt-get` | |
| RHEL, AlmaLinux, Rocky, CentOS, Oracle Linux | `dnf` / `yum` | EPEL otomatik açılır |
| Fedora | `dnf` | |
| openSUSE, SLES | `zypper` | |
| Arch, Manjaro | `pacman` | |
| Alpine | `apk` | Bir syslog servisi gerekir; OpenRC'de otomatik başlatılır |

- **Init sistemleri:** systemd (socket activation dahil), OpenRC, SysV.
- **Güvenlik duvarları:** firewalld (`firewallcmd-ipset`), nftables, iptables.
  Hiçbiri yoksa nftables kurulur.
- **Gereksinimler:** bash 4+, root yetkisi, OpenSSH sunucusu. IPv6
  kontrolleri için `ss` ya da `netstat`. RIPE sorguları için `curl` ya da
  `wget`.

Bu platformların hepsi **tasarım olarak** destekleniyor. Hiçbiri test
edilmedi; en baştaki uyarıya bakın.

## Bilinen sınırlamalar

- **Test edilmedi.** En baştaki uyarıya bakın.
- **Operatör verileri hatalı olabilir.**
  [Operatör muafiyeti](#operatör-muafiyeti) bölümündeki uyarıya bakın.
- **Hazır listeler yalnızca IPv4 içerir.** IPv6 için `--asn` ya da `--ignore`
  kullanın.
- **Muafiyetin bir bedeli var.** Milyonlarca adresi muaf tutmak, bu ağların
  içindeki bir saldırganın (örneğin ele geçirilmiş bir ev modeminin) hiç
  yasaklanmaması demektir.
- **Büyük AS listeleri:** Binlerce bloğu olan bir operatör `ignoreip` satırını
  çok uzatır. fail2ban için sorun değildir, ama ayar dosyası büyür.
- **fail2ban 0.11'den eskiyse:** Yedek çözüm olan `recidive` jail'i
  `/var/log/fail2ban.log` dosyasını okur. Bu dosya döndürüldüğünde
  (logrotate) eski yasaklar unutulabilir.
- **Yalnızca SSH jail'i** yapılandırılır.
- Betiğin günlük dosyası için **logrotate kaydı oluşturulmaz.** Dosya her
  çalıştırmada yalnızca birkaç KB büyür.

## Operatör listelerini düzenleme

Listeler `ssh-guard-kur.sh` dosyasının başındadır:

```bash
GROUP_ORDER=(ttnet turkcell vodafone ttmobil)
G_LABEL[ttnet]="Türk Telekom / TTNET (sabit hat)"
G_CIDRS[ttnet]="78.160.0.0/11 81.212.0.0/14 ..."

ASN_ORDER=(superonline turknet vodafonenet)
A_LABEL[superonline]="Turkcell Superonline (sabit hat)"; A_ASN[superonline]=34984
```

Yeni bir grup eklemek için `GROUP_ORDER`'a (ya da `ASN_ORDER`'a) bir kimlik
ekleyin, ardından etiketini ve bloklarını (ya da AS numarasını) tanımlayın.
İki sürümü de kullanıyorsanız aynı değişikliği `ssh-guard.sh` dosyasında da
yapın.

## Lisans

Copyright (C) 2026 snipeTR

Bu proje **GNU Affero Genel Kamu Lisansı v3.0 veya sonrası**
(AGPL-3.0-or-later) ile lisanslanmıştır. Ayrıntılar için [LICENSE](LICENSE).

Kısaca: Kullanabilir, değiştirebilir ve paylaşabilirsiniz. Dağıtırsanız ya da
değiştirilmiş bir sürümü başkalarının ağ üzerinden kullanmasına açarsanız,
kaynak kodunuzu aynı lisansla paylaşmanız gerekir. Bağlayıcı olan, İngilizce
lisans metnidir.
