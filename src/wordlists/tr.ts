// Turkish passphrase word list: 1403 words, log2(1403) = 10.45 bits per word.
// Elle seçilmiş yaygın Türkçe kelimeler; Tesseract OCR (Apache-2.0) Türkçe sözlüğüyle yazım denetiminden geçirildi.
// Part of FrostKey, MIT licensed.

const words: readonly string[] = `
abla acele acemi acı ada adalet adam adres adım ahenk ahtapot ahır ahşap aile akarsu akrep akrobat
aktör akvaryum akıl akım akış akşam alan alarm alay albay albüm alet alev alfabe alkış altı altın
alçak alın alıç ambalaj ambar amca amiral ampul ana anahtar anason anlam anne antik anı anıt
apartman araba arabacı aralık arena arkadaş arma armağan armut arsa artı arzu arı arşiv asker aslan
asma astronot ateş atkı atlas atlet atık avcı avize avlu avuç ayak ayakkabı ayar aydın ayna aynı
ayran ayrıntı ayva ayçiçeği ayı azim açlık açık ağaç ağustos ağır ağız aşk aşure aşçı baba baca
bacak badana badem bahar bahçe bakkal bakla bakır bal balina balkon balon balta balık bambu bando
bant banyo bardak barut barınak barış basamak baskı baston basın bavul bayan baykuş bayrak bayram
bağ baş başak başkent bebek beceri bekar bekçi belde belge bellek beniz benzin berber beton beyaz
beyin bez bezelye beşik biber bilet bilezik bilgi bilim bilye bina binbaşı birlik bisiklet bitki
bluz bodrum bolero bolluk bonbon borsa boru bostan bot boy boya boyun bozkır bozuk boğa boğaz boşluk
buhar bulmaca bulut burun burç buz buzdolabı buzul buğday böbrek böcek bölge börek börülce büfe
bülbül bülten büro bütün büyük bıyık bıçak cadde cam cami can canavar cennet cep cesaret cetvel
ceviz ceylan cilt cips civciv coğrafya cuma cumartesi cömert cüce cümle cırcır daire dakika dal
dalga dalış damat damga damla dana dans dantel dayı dağ dağcı dede defne defter deha demet demir
denge deniz depo dere derin derya desen destan deste dev deve devir devlet değer değirmen dikenli
dikiş dikkat dil dilek dilim dinamo direk direksiyon dirsek divan dizi dişli doktor dokuz dolap
dolma dolmuş dolu domates dondurma dondurucu dost dozer doğa doğu doğum dua duman durak duvar duygu
dönem dört döviz düdük dükkan dümen dünya dürbün dürüst düz düzen düğme düğün düş ebru ecdat ecza
eczane ejderha ekim ekmek ekran ekvator elbise eldiven elek elma elmas elçi emanet emek emir enerji
engel enginar enstrüman erik erkek erken erzak esin esinti eskiz esnaf etek etiket evrak evren eyer
ezgi eşek eşik eşya fanila fanus fare fasulye fatura fayans fener feribot fesleğen fidan fikir fil
filiz film fincan fiske fiyat fiyonk fizik fiş flüt folklor form fosil fotoğraf fren futbol fötr
fındık fırtına fırça fırın fıskiye gaga galeri garaj gardırop gazel gazete gazoz gece gelecek gelin
gelincik gemi genç gerdanlık gergedan gerçek gezgin gezi geçit gidon gitar giysi gizem gram gurbet
gurur gök gökdelen gökkuşağı göktaşı gökyüzü göl gölet gölge gömlek gönül göz gözcü gözlük göçmen
göğüs gübre güdü güfte gül gülüş gümrük gümüş gün güney güneş günlük gür gürgen gürültü güven
güvercin güz güç güğüm haber hacı hadise hafta hafız hakem hal hala halat halay halka halı hamak
hamal hamam hamur hane hançer hardal harita harman harç hasat hatıra hava havlu havuz havuç hayal
hayalet hayat hayvan hazine hazır hece hedef hediye hekim helva hemşehri hemşire hendek hesap heves
heykel hikaye hil hilal hindi hindiba hoca horon horoz hurda hurma huzur hıyar hız hızma hızır ibrik
ihlamur ihtiyar ikindi ikiz iklim ilaç ilham ilik ilim ilke ilçe imece incelik inci incir inek insan
ipek iplik irmik isim iskambil iskele iskemle ispinoz istakoz istasyon iyi izci izmarit iğne işaret
işlem işçi jeton jilet kabak kabile kablo kabuk kadeh kader kadife kadın kafa kafes kahraman
kahvaltı kahve kakao kalabalık kaldırım kale kalem kalkan kalorifer kalp kalıp kamera kamp kamyon
kamış kanal kanat kandil kanepe kanguru kantin kanun kanyon kapak kaplan kaplumbağa kaplıca kapı kar
kara karakol karanfil kardeş kargo karides karpuz kartal karton karyola karınca kase kasırga kat
katır kavak kavanoz kavuk kavun kavşak kaya kayak kayık kayısı kaz kazak kazan kaçak kağıt kaşar
kaşık kebap keklik kelebek kelime keman kemence kemer kemik kenar kent kepenk kepçe kertenkele
kervan kervansaray keski keten keçi keşif kibar kibrit kiler kilim kilise kilit kimlik kimya kira
kiraz kireç kirpi kitap kitaplık klavye koala kokteyl kol koltuk kolye komşu konak konfeti konser
kontrol kornet korsan koru kostüm kovan kovboy koyun koza koç koşu kraker kral kraliçe kravat krem
kristal kulak kule kulübe kum kumanda kumaş kumbara kumru kumsal kundak kundura kupa kurabiye
kurdele kurt kuru kurşun kutu kuyruk kuyu kuzey kuzine kuzu kuş köfte köken kömür kömürlük köpek
köprü körfez köstebek köy köşe küf kükürt külah kültür küme kümes küpe küpeşte küre kürek kütüphane
küçük kızak kızılcık lacivert lahana lahmacun lale lamba lastik lavabo lavanta lavaş leblebi leylek
lezzet liman limon lira lise lokanta lokma lokum lüfer lüle madalya maden mahalle mahsul makarna
makas makine mama manav mandal mandalina mangal mantar mantı manzara marangoz marul marş masa masal
masraf matbaa mavi maydanoz maymun mayo mayıs mazı mağara maşa meclis mecmua medeniyet mehtap mekik
mektup melek melez melodi memur mendil menekşe menzil mera mercan mercimek merdiven merkez mermer
mesafe mesaj mesire mesken meslek metre mevsim meydan meyve meze mezun meşale meşe midye mihenk
mihrap mikser millet mimar mimoza minare minder mineral miras misafir misket mizah miğfer mobilya
motor mozaik muhtar mum mumya musluk mutfak muz mücevher mürekkep müze müzik mısır nadir nakış
nalbant nalın nam nane nar nargile navlun nazar nazik nefes nehir nem nergis nesil nesne neşe
nilüfer nisan nişan nohut not nota numara nöbet obje ocak ocakbaşı oda odun oklava okul okur okyanus
olta omuz onur orak orkestra orkide orman orta ortak otel otobüs otomobil oya oyun oyuncak ozan
padişah palamut palto pamuk panayır pancar pano pansiyon papatya papağan para paraşüt park parke
parmak parsel paspas pasta pastırma patates patika patlıcan pazar pazartesi paşa pehlivan pekmez
pelikan pencere penguen perde pergel peri peron perşembe peynir peçe peçete pide pijama pilot pipo
pirinç pist piyano pişmaniye plaj plaka polis portakal posta pota poğaça pranga prens pul pusu
pusula püre pınar pırasa radyo raf rahat rakam raket rampa rasat ray rehber renk resim reçel reçete
rodeo roman romörk rota rozet ruh rulo rüya rüzgar rıhtım saat sabah saban sabun sabır sac sadık
safir saha sahan sahil sahne sahra sakal saksı sakız sal salata salep salkım salon salça salı saman
sanat sancak sandal sandalye sandık santral sapan saray sarmaşık sarı sarımsak satır savaşçı sayfa
sayı sağlık sebze seccade sedef sedir sedye sefa sefer seher sehpa sekiz sekreter selam sele semaver
sembol semt sendika sepet sepya seramik serap sergi serin sermaye sert serçe ses sevgi seyahat sihir
simit sincan sincap sinek sinema sinyal sirke sis sitem siyah soba sofra sohbet sokak somun son
sonat sonbahar soru sos soy soylu soğan soğuk spor sucuk sulak sultan sulu sumak suret söz sözlük
süpürge sürahi sürü süs süt sıcak sıfır sınav sınıf sıra sırt sırık tabak tabela tabure tahin taht
tahta tahıl takunya takvim takım talaş tambur tamir tanker tapınak tarak tarif tarih tarla tartı
tarçın tas tasarı tatil tatlı tava tavan tavla tavuk tavır tavşan taze taş tebeşir tekne tel telefon
tencere tepe tepsi terazi tereyağı terlik terzi tesis tespih teyze tezgah tilki tiyatro tohum tokat
tomurcuk top topaç toprak topuk tornavida tortu toz trafik trampet tramvay tren tulum turna turp
turta turşu tutam tutku tuz tuğla tören tüccar tüfek tünel türbe türkü tüy ucuz ufuk ulak ulus umman
umut usta uyku uzay uzman uzun uçak uçurtma uçurum uğur vadi vagon vaha vakıf vali vantilatör vapur
vardiya varil vasıta vatan vazo vecize vergi vezir vida viyolonsel vişne yaban yadigar yaka yakut
yalak yalı yamaç yankı yaprak yapı yarasa yarım yarış yasemin yastık yatak yatırım yay yayla yayık
yayın yaz yazar yazı yağ yağmur yaşam yedek yel yelek yelken yelpaze yemek yemiş yemlik yenge yengeç
yeni yer yeşil yiğit yokuş yol yolcu yonca yorgan yorum yosun yoğurt yumak yumurta yumuşak yunus
yurt yuva yük yüksek yürek yüz yüzbaşı yüzük yıl yılan yıldız zabıta zafer zakkum zaman zambak
zanaat zar zarf zebra zeki zemin zerre zeytin zil zincir zindan zirve zurna zümrüt zürafa çaba çadır
çakmak çakıl çalgı çalı çam çamaşır çamur çan çanak çanta çark çarşaf çarşı çatal çatlak çatı çay
çaydanlık çağ çekirdek çekiç çekmece çelik çene çerçeve çete çevre çeyrek çeşit çeşme çift çiftlik
çikolata çilek çim çini çivi çiy çizgi çizim çizme çiçek çiğ çoban çocuk çorap çorba çoğunluk çubuk
çuha çukur çuval çöl çömlek çörek çıkış çınar çıra çırak ödül ölçek ölçü ömür öncü önder ördek ören
örgü örnek örtü örümcek öykü özgür özlem öğle öğrenci öğretmen öğün ücra ücret ülke ünite üniversite
ünlü üstat üzüm ılgın ılık ırgat ırmak ıslak ıspanak ıssız ızgara ışık şafak şahin şahit şair şal
şalgam şamandıra şamdan şampiyon şantiye şapka şarkı şato şebeke şeftali şehir şehzade şeker şekil
şelale şemsiye şenlik şerbet şerit şezlong şifre şimdi şimşek şirin şirket şiş şişe şura şöhret
şölen şövalye
`.trim().split(/\s+/);

export default words;
