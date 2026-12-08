# Sarmal

[English](README.md) · Türkçe

*Sarmal*'ı **jakalijey** tasarladı. **Deneysel** bir zarf şifresidir: bir mesaj tek bir alıcı için kilitlenir ve onu açan anahtar üç (isteğe bağlı olarak dört) iplikten birbirine sarılarak elde edilir.

**Durum: incelenmemiş bir deney.** Yazarları dışında henüz kimse saldırmadı. Gerçek sırları bununla korumayın. Kırılabilsin diye yayımlıyoruz.

## Fikir

Hücre herkese açık bir makinedir; sır onun genomudur.

```
genom   = iplik 1 (alıcının uzun ömürlü anahtarıyla X25519)
        + iplik 2 (alıcının dönem anahtarıyla X25519)
        + iplik 3 (alıcının dönem anahtarıyla ML-KEM-768; iplik 2 ve 3 dönemle birlikte ölür)
        + isteğe bağlı bir el ipliği (iki kişinin matematik kullanmadan paylaştığı bir sır)
makine  = genomla anahtarlanmış RandomX; zarfın her anahtarı makineden çıkar
gövde   = oda3(oda2(oda1(dolgulu mesaj)))     odaların sırası makineden çıkar
```

- **Yan yana iki anahtar anlaşması:** X25519 (klasik) ve ML-KEM-768 (kuantum sonrası, FIPS 203). Saldırganın ikisini de kırması gerekir.
- **Üç oda, üç farklı temel yapı:** AES-256-GCM, SHAKE256 üzerinde geniş bloklu bir Feistel ağı ve RandomX makinesinin ürettiği bir akış. Biri düşerse diğer ikisi mesajı korumaya devam eder.
- **Her anahtar tahmini pahalıdır:** saldırgan, tahmin ettiği bir genomu denemek için bir RandomX makinesi kurmak zorundadır (yaklaşık 0,4 saniye ve 256 MB). Bunu atlatan ucuz bir kestirme yol yoktur.
- **Ömür:** bir dönem bittiğinde anahtarları silinir ve o dönemin zarflarını sahibi de dahil kimse açamaz. Tek kullanımlık bir zarf açıldığı anda ölür.
- **El ipliği:** iki kişi yüz yüze bir sır paylaşırsa, iki anahtar anlaşması da kırılsa zarf dayanır. Birbirini tanımayanlar böyle bir ipliği ortak tanıdıklar üzerinden kurabilir.
- **Kapılar:** bir sır beş paya bölünebilir; herhangi üçü sırrı geri verir.

Yapının tam tarifi [SPEC.md](SPEC.md)'de (İngilizce). Zarflar yaklaşık 1,3 KB'tır; bir dizüstü bilgisayarda kilitlemek yaklaşık bir saniye, açmak yaklaşık 0,4 saniye sürer.

## Derleme ve çalıştırma

Rust (1.87 ya da daha yeni) ve bir C/C++ derleyicisi gerekir. CI yalnız güncel kararlı sürümle derler; alt sınır orada denetlenmez. RandomX, `third_party/RandomX` içinden derlenir (BSD-3-Clause, tevador).
x86_64 (MSVC dahil) ve AArch64 üzerinde derleme desteklenir. AArch64 için MSVC dışında bir araç zinciri ve ARMv8 Crypto Extensions gerekir.

```
cargo build --release
target/release/sarmal selftest     # kilitleme/açma testleri
target/release/sarmal attack       # kendi tasarımımıza denediğimiz saldırılar
target/release/sarmal vectors      # test vektörlerini yazdırır (vectors.json ile aynı)
target/release/sarmal challenge solve <challenge.json>   # yayımlanmış bir meydan okuma zarfını açar
```

## Kendin dene

- **Tarayıcıda:** [Sarmal'ı bir Codespace'te aç](https://codespaces.new/jakalijey/sarmal). Kapsayıcı açılırken Sarmal'ı derler; sonra `cargo test --release`, `target/release/sarmal selftest` ya da `target/release/sarmal attack` çalıştır.
- **GitHub'da:** [experiments](../../actions/workflows/experiments.yml) iş akışı her hafta küçük bir meydan okuma zarfı yapar, onu arayarak açar ve dosyaları bir yapıt olarak saklar. [attack](../../actions/workflows/attack.yml) iş akışı saldırılarımızı her hafta çalıştırır. Her çalışmanın günlüğü herkese açıktır.
- **Kendi saldırın:** bir meydan okuma dosyası bir zarfı ve en düşük bitleri gizlenmiş genomunu içerir (bkz. SPEC.md, "Challenge files"). Gizli değerlerin hepsini aramadan birini açmak bir kırılmadır; nasıl yaptığını bize anlat.

## Açık olduğunu bildiklerimiz

1. **Yalnız yazarlar saldırdı.** Kendi saldırılarımızdan geçmesi, delik bulmadığımız anlamına gelir; delik olmadığı anlamına gelmez.
2. **Hem X25519 hem ML-KEM düşerse,** el ipliği olmayan zarflar açılır. ML-KEM, yeni sonuçların gelmeye devam ettiği bir alan olan kafes problemlerine dayanır; burada asla tek başına kullanılmamasının sebebi budur.
3. **Ömür, bir anahtarı silinmeden önce kopyalamış birini durdurmaz.**
4. **Yeni olan yapı ve maliyettir, yeni bir zor problem değil.** Oda C, RandomX'in sonundaki özet işlevi kadar güçlüdür, daha fazla değil. Bir zarfın bütün anahtarları tek bir genomdan gelir: odalar bozulmuş bir temel yapıya karşı korur, çalınmış bir genoma karşı değil.

Onu ya da bir parçasını kırarsan, lütfen nasıl yaptığını bize anlat.

## Lisans

Telif hakkı (c) 2026 jakalijey. Tüm hakları saklıdır.

Kod okunmak, denenmek ve saldırılmak için yayımlanmıştır. Kullanma, kopyalama, değiştirme ya da dağıtma lisansı verilmez. Issue ve pull request açabilirsin; bir pull request'i yalnız sahibi birleştirir. `third_party/RandomX` kendi BSD-3-Clause lisansını korur ([third_party/RandomX/LICENSE](third_party/RandomX/LICENSE)).

Bu çeviri yol göstermek içindir; İngilizce [README.md](README.md) ile arasında fark olursa İngilizcesi geçerlidir.
