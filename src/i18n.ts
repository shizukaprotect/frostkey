// FrostKey UI translations (English and Turkish).
// Static text lives in index.html and is marked with data-i18n* attributes; its English version is
// read from the markup itself, so only the Turkish strings are listed for it here. Dynamic text
// (status lines, warnings, units) has both languages below. Strings marked for data-i18n-html are
// trusted constants from this file, never user input.

import { staticHTML } from "./trusted.ts";

export type Lang = "en" | "tr";
type Params = Record<string, string | number>;

const STATIC_TR: Record<string, string> = {
  tagline: "Tarayıcıda çalışan kripto araç seti · her şey cihazında çalışır",
  install: "Uygulamayı yükle",
  badgeTitle: "Güvenlik politikası (CSP) yalnızca tek bir adrese izin verir: isteğe bağlı sızıntı kontrolü",
  tabStrength: "Güç",
  tabGenerator: "Şifre üretici",
  tabPassphrase: "Parola cümlesi",
  tabHash: "Hash",
  tabEncrypt: "Şifrele",
  strengthTitle: "Şifre gücü",
  strengthHint: "Saniyede 10 milyar deneme yapan bir saldırganın şifreyi ne kadar sürede kırabileceğini tahmin eder; kırma araçlarının önce denediklerini bilir: yaygın şifreler, kelimeler, isimler, yıllar ve klavye dizileri.",
  pwPlaceholder: "Bir şifre yaz",
  show: "Göster",
  rating: "Değerlendirme",
  entropy: "Entropi",
  crackTime: "Kırılma süresi",
  breachTitle: "Bilinen sızıntılar",
  breachHint: 'Şifreyi k-anonimlik yöntemiyle <a href="https://haveibeenpwned.com/Passwords" rel="noreferrer">Have I Been Pwned</a> üzerinde arar: şifrenin kendisi asla gönderilmez, yalnızca SHA-1 özetinin ilk 5 karakteri gönderilir. FrostKey\'in yapabildiği tek ağ isteği budur ve sadece butona bastığında yapılır.',
  breachBtn: "Sızıntıları kontrol et",
  genTitle: "Şifre üretici",
  genHint: "Reddetmeli örnekleme ile <code>crypto.getRandomValues</code> kullanır; böylece her karakterin gelme olasılığı eşittir.",
  copy: "Kopyala",
  length: "Uzunluk",
  generate: "Üret",
  ppTitle: "Parola cümlesi üretici",
  ppHint: "Rastgele kelimeler, rastgele karakterlerden daha kolay akılda kalır. Her rastgele kelime log₂(liste boyutu) bit ekler; FrostKey yaklaşık 77 bit için yeterli kelimeyle başlar: 7.772 kelimelik EFF listesinden 6, 2.113 kelimelik Türkçe listeden 7 kelime. İngilizce liste EFF Large Wordlist'tir (CC BY 3.0 US).",
  ppAsk: "Kendi kelime dosyan var mı?",
  ppYes: "Evet, dosyamı kullan",
  ppNo: "Hayır, hazır listeyi kullan",
  ppFormat: "FrostKey yalnızca <strong>.txt</strong> dosyalarındaki metin bloklarını okuyabilir: her satırda bir kelime, sırayla. Örnek:",
  ppFormat2: "Böyle bir dosya üç kelime verir. Dosyan cihazında kalır, hiçbir yere yüklenmez.",
  ppFileTitle: "Kelime dosyan",
  ppFileDrop: ".txt dosyası seç ya da buraya bırak",
  ppPaste: "…ya da kelimeleri yapıştır",
  ppMinHint: "En az 64 farklı kelime gerekir. Tekrarlanan kelimeler ve kelime olmayan satırlar atlanır.",
  back: "Geri",
  ppUse: "Bu kelimeleri kullan",
  ppListLabel: "Hazır kelime listesi",
  langEnglish: "İngilizce (EFF)",
  change: "Değiştir",
  wordList: "Kelime listesi",
  separator: "Ayraç",
  words: "Kelime sayısı",
  capitalise: "Baş harfleri büyük",
  addNumber: "Sayı ekle",
  pickTitle: "Kelimeleri kendin seç",
  pickHint: "Listeye göz at ve parolana girmesini istediğin kelimelere dokun; rastgele yerlere konurlar, kalan yerleri rastgele kelimeler doldurur. Kendi seçtiğin kelimeler rastgele olmadığı için yukarıdaki entropiye sayılmaz.",
  clear: "Temizle",
  searchList: "Listede ara",
  hashTitle: "Hash",
  hashHint: "SHA-1 yalnızca dosya doğrulama (checksum) için gösterilir; güvenlik amaçlı kullanım için kırılmıştır.",
  hashPlaceholder: "Hash'i alınacak metin",
  hashFile: "…ya da bir dosya seç / bırak",
  encTitle: "Metin şifrele",
  encHint: "Argon2id ile (19 MiB bellek, 2 tur) türetilen anahtar, her seferinde yeni bir salt ve IV ile AES-256-GCM. Metne yapılan her değişiklik fark edilir. Eski FK1 metinleri de çözülür.",
  encPlaceholder: "Düz metin ya da çözülecek bir FK2.… metni",
  password: "Parola",
  encrypt: "Şifrele",
  decrypt: "Çöz",
  result: "Sonuç",
  filesTitle: "Dosyalar",
  filesHint: "4 GB'a kadar herhangi bir dosyayı (PDF, fotoğraf, video, zip…) <code>.fkey</code> (ya da <code>.age</code>) dosyasına şifrele ya da çözmek için bir <code>.fkey</code> veya <code>.age</code> dosyası seç. Dosya 1 MiB'lık parçalar halinde işlenir ve her parça ayrı doğrulanır; orijinal adı geri gelir. Dosya cihazından hiç çıkmaz.",
  fileDrop: "Bir dosya seç ya da buraya bırak",
  encDownload: "Şifrele ve indir",
  jwtTitle: "JWT denetleyici",
  jwtHint: "Bir token'ı çözer ve risklerini gösterir. Aşağıda imza doğrulanmadan gösterdiklerine asla güvenme.",
  jwtLabel: "JWT",
  checksums: "sağlama değerleri",
  pwPersonal: "İsteğe bağlı: adın, doğum yılın, evcil hayvanın, şehrin… (hiçbir yere gönderilmez, saklanmaz)",
  fileFormat: "Şifreleme biçimi",
  fmtFkey: "FrostKey (.fkey): Argon2id, dosya adını saklar",
  fmtAge: "age (.age): age ve rage araçlarıyla açılır",
  toolsLabel: "Araçlar",
  ppWordsLabel: "Kelime listesi, her satıra bir kelime",
  jwtVerifyTitle: "İmzayı doğrula",
  jwtVerifyHint: "HS256/384/512: gizli anahtar. RS, PS, ES ve EdDSA: açık anahtar (PEM, PKCS#1 ya da JWK), sertifika ya da JWKS (anahtar kid ile seçilir). Asla özel anahtar yapıştırma.",
  jwtIss: "Beklenen yayıncı (iss), isteğe bağlı",
  jwtAud: "Beklenen hedef kitle (aud), isteğe bağlı",
  jwtKeyLabel: "Gizli anahtar ya da açık anahtar",
  jwtVerify: "Doğrula",
  source: "kaynak kod",
  by: "geliştiren:",
};

const DYN = {
  en: {
    copied: "Copied",
    hide: "Hide",
    show: "Show",
    bits: "{n} bits",
    "label.0": "very weak", "label.1": "weak", "label.2": "fair", "label.3": "strong", "label.4": "very strong",
    "note.common": "This is one of the most common passwords.",
    "note.repeat": "Avoid repeating the same character.",
    "note.sequence": "Avoid sequences like 1234 or qwerty.",
    "note.year": "Years at the end are easy to guess.",
    "note.short": "Use at least 12 characters.",
    "note.mix": "Mix upper case, digits and symbols.",
    "note.words": "It is built from words or names: cracking tools try those first.",
    "note.personal": "It contains your personal information: a targeted attacker tries that first.",
    "note.pattern": "Word + separator + number patterns are among the first that cracking tools try.",
    "unit.instant": "instant", "unit.centuries": "centuries+",
    "unit.seconds": "{n} seconds", "unit.minutes": "{n} minutes", "unit.hours": "{n} hours", "unit.days": "{n} days", "unit.years": "{n} years",
    clickToCopy: "Click to copy",
    needPassword: "Enter a password first.",
    deriveEnc: "Deriving key and encrypting…",
    deriveDec: "Deriving key and decrypting…",
    encDone: "Encrypted. Share the payload; send the password another way.",
    decDone: "Decrypted and authenticated.",
    fileTooBig: "Files up to 4 GB are supported.",
    fileCancelled: "Cancelled: no file was saved.",
    filePartial: "Part of the file may already be in your Downloads folder. It is incomplete: delete it.",
    heavyKdf: "This file asks for unusually heavy key derivation ({desc}). It may take a long time and can crash the tab on a phone. Continue?",
    clipCleared: "Copied. The clipboard is cleared in {s} s.",
    pwCleared: "Passwords and keys were cleared after {min} minutes in the background.",
    fileMemory: "This browser keeps the result in memory until it is saved; on phones very large files may fail. Chrome, Edge and Firefox write straight to disk.",
    encrypting: "Encrypting… {pct}%",
    decrypting: "Decrypting and verifying… {pct}%",
    decDownload: "Decrypt & download",
    encDownload: "Encrypt & download",
    fileDetected: "FrostKey file detected: enter its password to decrypt it.",
    fileReady: "Ready to encrypt.",
    fileDecDone: "Decrypted and verified: {name} ({size}).",
    fileEncDone: "Encrypted: {name} ({size}). Keep the password safe; it cannot be recovered.",
    typeFirst: "Type a password first.",
    checking: "Checking…",
    pwned: "Found in {n} breaches. Do not use this password.",
    notPwned: "Not found in known breaches. That alone does not make it strong.",
    checkFailed: "Check failed: {msg}",
    offline: "You are offline; the breach check needs a connection.",
    usingFile: "Using your file",
    usingFileNamed: "Using your file “{name}”",
    usingBuiltin: "Using the built-in list:",
    nWords: "{n} words",
    ownPicks: "{k} of {n} words are your own picks and are not counted as random.",
    lowEntropy: "Below 50 bits: add words or pick fewer of your own.",
    pickLimit: "You can pick up to {n} words; raise the word count to pick more.",
    noMatch: "No words match your search.",
    showing: "Showing {k} of {n} words. Type to search the rest.",
    pickedCount: "Picked {k} / {n}",
    found: "Found {n} different words",
    dupes: "{n} duplicates removed",
    skipped: "{n} lines skipped",
    addMore: "Add at least {n} more.",
    onlyTxt: "Only .txt files can be read.",
    fileLimit: "Word files are limited to 5 MB.",
    "jwt.alg-none": 'alg is "none": the token is unsigned and must be rejected.',
    jwtValid: "Signature is valid ({alg}). The token was signed with this key and not changed.",
    jwtInvalid: "Signature is NOT valid ({alg}): wrong key, or the token was changed.",
    jwtValidBut: "Signature is valid ({alg}), but do not accept the token:",
    jwtMismatch: "{claim} is \"{actual}\", expected \"{expected}\".",
    "jwtWeak.short-secret": "But the secret is shorter than {alg} needs, so it may be guessed.",
    "jwtWeak.small-rsa": "But the RSA key is shorter than 2048 bits, which is no longer safe.",
    "jwtWeak.roca": "But this key has the ROCA flaw (CVE-2017-15361): its private key can be worked out. Replace it.",
    "jwt.hmac": "{alg} uses a shared secret; make sure it is long and random.",
    "jwt.expired": "The token has expired (exp is in the past).",
    "jwt.no-exp": "No exp claim: the token never expires.",
    "jwt.not-yet": "The token is not valid yet (nbf is in the future).",
  },
  tr: {
    copied: "Kopyalandı",
    hide: "Gizle",
    show: "Göster",
    bits: "{n} bit",
    "label.0": "çok zayıf", "label.1": "zayıf", "label.2": "orta", "label.3": "güçlü", "label.4": "çok güçlü",
    "note.common": "Bu, en sık kullanılan şifrelerden biri.",
    "note.repeat": "Aynı karakteri art arda tekrarlama.",
    "note.sequence": "1234 ya da qwerty gibi dizilerden kaçın.",
    "note.year": "Sondaki yıllar kolay tahmin edilir.",
    "note.short": "En az 12 karakter kullan.",
    "note.mix": "Büyük harf, rakam ve sembolleri karıştır.",
    "note.words": "Kelime ya da isimlerden oluşuyor: kırma araçları önce bunları dener.",
    "note.personal": "Kişisel bilgilerini içeriyor: seni hedef alan biri önce bunları dener.",
    "note.pattern": "Kelime + ayraç + sayı kalıpları, kırma araçlarının ilk denediği şeylerdendir.",
    "unit.instant": "anında", "unit.centuries": "yüzyıllar+",
    "unit.seconds": "{n} saniye", "unit.minutes": "{n} dakika", "unit.hours": "{n} saat", "unit.days": "{n} gün", "unit.years": "{n} yıl",
    clickToCopy: "Kopyalamak için dokun",
    needPassword: "Önce bir parola gir.",
    deriveEnc: "Anahtar türetiliyor ve şifreleniyor…",
    deriveDec: "Anahtar türetiliyor ve çözülüyor…",
    encDone: "Şifrelendi. Şifreli metni paylaş; parolayı başka bir yoldan gönder.",
    decDone: "Çözüldü ve doğrulandı.",
    fileTooBig: "4 GB'a kadar dosyalar desteklenir.",
    fileCancelled: "İptal edildi: dosya kaydedilmedi.",
    filePartial: "Dosyanın bir kısmı İndirilenler klasörüne yazılmış olabilir. O dosya eksik: silin.",
    heavyKdf: "Bu dosya alışılmadık derecede ağır anahtar türetme istiyor ({desc}). Uzun sürebilir ve telefonda sekmeyi çökertebilir. Devam edilsin mi?",
    clipCleared: "Kopyalandı. Pano {s} sn sonra temizlenecek.",
    pwCleared: "Sayfa {min} dakika arka planda kaldığı için parolalar ve anahtarlar silindi.",
    fileMemory: "Bu tarayıcı sonucu kaydedene kadar bellekte tutar; telefonlarda çok büyük dosyalar başarısız olabilir. Chrome, Edge ve Firefox doğrudan diske yazar.",
    encrypting: "Şifreleniyor… %{pct}",
    decrypting: "Çözülüyor ve doğrulanıyor… %{pct}",
    decDownload: "Çöz ve indir",
    encDownload: "Şifrele ve indir",
    fileDetected: "FrostKey dosyası algılandı: çözmek için parolasını gir.",
    fileReady: "Şifrelemeye hazır.",
    fileDecDone: "Çözüldü ve doğrulandı: {name} ({size}).",
    fileEncDone: "Şifrelendi: {name} ({size}). Parolayı güvende tut; kurtarılamaz.",
    typeFirst: "Önce bir şifre yaz.",
    checking: "Kontrol ediliyor…",
    pwned: "{n} sızıntıda bulundu. Bu şifreyi kullanma.",
    notPwned: "Bilinen sızıntılarda bulunmadı. Bu tek başına şifreyi güçlü yapmaz.",
    checkFailed: "Kontrol başarısız: {msg}",
    offline: "Çevrimdışısın; sızıntı kontrolü için internet gerekir.",
    usingFile: "Kendi dosyan kullanılıyor",
    usingFileNamed: "Kendi dosyan kullanılıyor: “{name}”",
    usingBuiltin: "Hazır liste:",
    nWords: "{n} kelime",
    ownPicks: "{n} kelimeden {k} tanesini sen seçtin; bunlar rastgele sayılmaz.",
    lowEntropy: "50 bitin altında: kelime sayısını artır ya da daha az kelime seç.",
    pickLimit: "En fazla {n} kelime seçebilirsin; daha fazlası için kelime sayısını artır.",
    noMatch: "Aramana uyan kelime yok.",
    showing: "{n} kelimeden {k} tanesi gösteriliyor. Diğerleri için arama yap.",
    pickedCount: "Seçilen {k} / {n}",
    found: "{n} farklı kelime bulundu",
    dupes: "{n} tekrar atıldı",
    skipped: "{n} satır atlandı",
    addMore: "En az {n} kelime daha ekle.",
    onlyTxt: "Sadece .txt dosyaları okunabilir.",
    fileLimit: "Kelime dosyaları en fazla 5 MB olabilir.",
    "jwt.alg-none": 'alg değeri "none": token imzasız, reddedilmeli.',
    jwtValid: "İmza geçerli ({alg}). Token bu anahtarla imzalanmış ve değiştirilmemiş.",
    jwtInvalid: "İmza GEÇERSİZ ({alg}): anahtar yanlış ya da token değiştirilmiş.",
    jwtValidBut: "İmza geçerli ({alg}), ama token'ı kabul etme:",
    jwtMismatch: "{claim} değeri \"{actual}\", beklenen \"{expected}\".",
    "jwtWeak.short-secret": "Ama gizli anahtar {alg} için gerekenden kısa, tahmin edilebilir.",
    "jwtWeak.small-rsa": "Ama RSA anahtarı 2048 bitten kısa, artık güvenli sayılmıyor.",
    "jwtWeak.roca": "Ama bu anahtarda ROCA açığı var (CVE-2017-15361): özel anahtarı hesaplanabilir. Değiştir.",
    "jwt.hmac": "{alg} ortak bir gizli anahtar kullanır; anahtarın uzun ve rastgele olduğundan emin ol.",
    "jwt.expired": "Token'ın süresi dolmuş (exp geçmişte).",
    "jwt.no-exp": "exp alanı yok: token hiç sona ermez.",
    "jwt.not-yet": "Token henüz geçerli değil (nbf gelecekte).",
  },
} as const satisfies Record<Lang, Record<string, string>>;

export type MsgKey = keyof (typeof DYN)["en"];

// Error messages thrown by the core are English; these patterns translate the ones users can see.
const ERRORS_TR: [RegExp, string][] = [
  [/^password is required$/, "Parola gerekli."],
  [/^not a FrostKey payload$/, "Bu bir FrostKey şifreli metni değil."],
  [/^payload is not valid base64$/, "Şifreli metin geçerli base64 değil."],
  [/^payload is truncated$/, "Şifreli metin eksik."],
  [/^wrong password or tampered data$/, "Parola yanlış ya da veri değiştirilmiş."],
  [/^wrong password or tampered file$/, "Parola yanlış ya da dosya değiştirilmiş."],
  [/^not a FrostKey file$/, "Bu bir FrostKey dosyası değil."],
  [/^file is truncated$/, "Dosya eksik."],
  [/^file is corrupted$/, "Dosya bozuk."],
  [/^file is larger than 256 MB$/, "Dosya 256 MB'tan büyük."],
  [/^file is larger than 4 GB$/, "Dosya 4 GB'tan büyük."],
  [/^file is truncated or corrupted$/, "Dosya eksik ya da bozuk."],
  [/^file is truncated or tampered$/, "Dosya eksik ya da değiştirilmiş."],
  [/^unsupported key-derivation settings$/, "Desteklenmeyen anahtar türetme ayarları."],
  [/^pick at least one character set$/, "En az bir karakter grubu seç."],
  [/^length is shorter than the number of sets$/, "Uzunluk, seçilen karakter grubu sayısından kısa."],
  [/^a word list needs at least (\d+) different words$/, "Kelime listesinde en az $1 farklı kelime olmalı."],
  [/^use between 3 and 12 words$/, "3 ile 12 arasında kelime kullan."],
  [/^you picked (\d+) words for a (\d+)-word passphrase$/, "$2 kelimelik bir parola için $1 kelime seçtin."],
  [/^lists are limited to (.+) words$/, "Listeler en fazla $1 kelime olabilir."],
  [/^enter a password first$/, "Önce bir şifre gir."],
  [/^key derivation failed$/, "Anahtar türetme başarısız oldu."],
  [/^breach service answered (\d+)$/, "Sızıntı servisi $1 hatası döndürdü."],
  [/^a JWT has three dot-separated parts$/, "Bir JWT noktayla ayrılmış üç bölümden oluşur."],
  [/^(header|payload) is not valid base64url JSON$/, "$1 geçerli base64url JSON değil."],
  [/^the token is unsigned \(alg none\)$/, "Token imzasız (alg none)."],
  [/^enter the secret or public key$/, "Gizli anahtarı ya da açık anahtarı gir."],
  [/^paste the public key, not a certificate$/, "Sertifikayı değil, açık anahtarı yapıştır."],
  [/^convert the PKCS#1 key to an SPKI PEM \(BEGIN PUBLIC KEY\)$/, "PKCS#1 anahtarını SPKI PEM (BEGIN PUBLIC KEY) biçimine dönüştür."],
  [/^never paste a private key; use the public key$/, "Asla özel anahtar yapıştırma; açık anahtarı kullan."],
  [/^the PEM key is not valid base64$/, "PEM anahtarı geçerli base64 değil."],
  [/^the JWK is not valid JSON$/, "JWK geçerli JSON değil."],
  [/^refusing to check an HS token with a public key \(algorithm confusion\)$/, "HS token'ı açık anahtarla kontrol edilmez (algoritma karışıklığı saldırısı)."],
  [/^(\S+) needs a public key, not a secret$/, "$1 gizli anahtar değil, açık anahtar ister."],
  [/^the token has critical header extensions \(crit\) that FrostKey does not support$/, "Token'da FrostKey'in desteklemediği kritik başlık uzantıları (crit) var; doğrulanmadı."],
  [/^cancelled: the key-derivation settings are too heavy$/, "İptal edildi: anahtar türetme ayarları çok ağır."],
  [/^unsupported algorithm: (.+)$/, "Desteklenmeyen algoritma: $1"],
  [/^the certificate is malformed$/, "Sertifika bozuk."],
  [/^the token has no kid, so paste a single key instead of a JWKS$/, "Token'da kid yok; JWKS yerine tek bir anahtar yapıştır."],
  [/^no key in the JWKS has kid (.+)$/, "JWKS'te kid değeri $1 olan anahtar yok."],
  [/^several keys in the JWKS have kid (.+)$/, "JWKS'te kid değeri $1 olan birden fazla anahtar var."],
  [/^the JWKS mixes shared secrets with public keys$/, "JWKS'te gizli anahtarlarla açık anahtarlar bir arada."],
  [/^the token is not strict base64url: it has padding, spaces or stray characters$/, "Token kurallı base64url değil: dolgu, boşluk ya da fazladan karakter içeriyor."],
  [/^the RSA key is broken: its public exponent is unusable$/, "RSA anahtarı bozuk: açık üssü kullanılamaz."],
  [/^this key is not for signatures$/, "Bu anahtar imza için değil."],
  [/^the key is for (\S+), not (\S+)$/, "Bu anahtar $2 için değil, $1 için."],
  [/^not an age file$/, "Bu bir age dosyası değil."],
  [/^age header is malformed$/, "age başlığı bozuk."],
  [/^this age file is encrypted to a key, not a passphrase$/, "Bu age dosyası parolayla değil, bir anahtarla şifrelenmiş."],
  [/^age file needs too much memory \(log2 N = (\d+)\)$/, "Bu age dosyası çok fazla bellek istiyor (log2 N = $1)."],
  [/^the key does not fit (\S+)$/, "Anahtar $1 ile uyumlu değil."],
];

const STORAGE_KEY = "frostkey.lang";
const original = new WeakMap<Element, Record<string, string>>();
let current: Lang = "en";

export function detectLang(): Lang {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "en" || saved === "tr") return saved;
  } catch { /* storage blocked */ }
  return navigator.languages?.some((l) => l.toLowerCase().startsWith("tr")) ? "tr" : "en";
}

export const lang = (): Lang => current;
export const numberLocale = (): string => (current === "tr" ? "tr-TR" : "en-US");
export const fmt = (n: number): string => n.toLocaleString(numberLocale());

export function t(key: MsgKey, params: Params = {}): string {
  const s: string = DYN[current][key] ?? DYN.en[key];
  return s.replace(/\{(\w+)\}/g, (_, k: string) => String(params[k] ?? `{${k}}`));
}

export function translateError(message: string): string {
  if (current === "en") return message;
  for (const [re, tr] of ERRORS_TR) if (re.test(message)) return message.replace(re, tr);
  return message;
}

/** Apply the language to every element marked with data-i18n, data-i18n-html, -placeholder, -title, -aria-label. */
export function applyStatic(root: ParentNode = document): void {
  const attrs: [string, (el: HTMLElement, v: string) => void, (el: HTMLElement) => string][] = [
    ["data-i18n", (el, v) => { el.textContent = v; }, (el) => el.textContent ?? ""],
    ["data-i18n-html", (el, v) => { el.innerHTML = staticHTML(v); }, (el) => el.innerHTML],
    ["data-i18n-placeholder", (el, v) => el.setAttribute("placeholder", v), (el) => el.getAttribute("placeholder") ?? ""],
    ["data-i18n-title", (el, v) => el.setAttribute("title", v), (el) => el.getAttribute("title") ?? ""],
    ["data-i18n-aria-label", (el, v) => el.setAttribute("aria-label", v), (el) => el.getAttribute("aria-label") ?? ""],
  ];
  for (const [attr, set, get] of attrs) {
    root.querySelectorAll<HTMLElement>(`[${attr}]`).forEach((el) => {
      const key = el.getAttribute(attr)!;
      const store = original.get(el) ?? {};
      store[attr] ??= get(el); // remember the English text from the markup
      original.set(el, store);
      set(el, current === "tr" ? (STATIC_TR[key] ?? store[attr]!) : store[attr]!);
    });
  }
}

export function setLang(next: Lang): void {
  current = next;
  if (typeof document === "undefined") return; // unit tests
  try { localStorage.setItem(STORAGE_KEY, next); } catch { /* storage blocked */ }
  document.documentElement.lang = next;
  document.title = next === "tr" ? "FrostKey: tarayıcıda çalışan kripto araç seti" : "FrostKey — client-side crypto toolkit";
  applyStatic();
}

/** Exposed for tests. */
export const staticKeys = (): string[] => Object.keys(STATIC_TR);
export const messageKeys = (l: Lang): string[] => Object.keys(DYN[l]);
