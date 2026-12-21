// Turkish passphrase word list: 2113 words, log2(2113) = 11.05 bits per word.
// Elle seçilmiş yaygın Türkçe kelimeler; Tesseract OCR (Apache-2.0) Türkçe sözlüğüyle yazım denetiminden geçirildi.
// No two words become the same when typed without Turkish letters (e.g. sis / şiş), so a
// passphrase can be typed on any keyboard. Part of FrostKey, MIT licensed.

const words: readonly string[] = `
abajur abla acele acemi acil acı ada adak adalet adam adaçayı adet adres adım afiş ahbap ahenk ahize
ahtapot ahır ahşap aile akademi akarsu akasya akik akraba akrabalık akrep akrobat aksesuar aksiyon
aktör akvaryum akça akçaağaç akıl akım akış akşam akşamüstü alabalık alan alarm alay albay albüm
alet alev alfabe alkış altlık altı altıgen altın alçak alçakgönüllü alçı alüminyum alıcı alın alıntı
alıç alışveriş ambalaj ambar amblem ambulans amca amfi amiral ampul ana anahtar anahtarlık anason
andız anket anlam anne anten antik antika antre antrenör anı anıt apartman apre araba arabacı
arabesk aralık arapsaçı arapça arazi araç ardiye ardıç arena arkadaş arkeolog arma armatür armağan
armoni armut arpa arpacık arsa artist artı arzu arı arşiv asansör asfalt asil asker aslan asma aspir
astar astronom astronot atasözü atelye ateş ateşböceği atkuyruğu atkı atlas atlet atölye atık avcı
avcılık avize avlu avokado avukat avuç ayak ayakkabı ayakkabılık ayar ayarlı ayaz aydın aydınlık
ayna aynı ayran ayraç ayrıcalık ayrıntı ayva ayçiçek ayçiçeği ayı azim azimli azık açkı açlık açık
ağaç ağustos ağıl ağır ağız aşama aşevi aşk aşure aşçı baba baca bacak badana badem bahane bahar
baharat bahçe bahçıvan bakkal bakla baklava bakraç bakır bakış bal baldıran baldız balerin balina
balkabağı balkon balmumu balon balta balya balık balıkçı bambaşka bambu bandaj bando banka bankacı
banket bant banyo barbunya bardak baret barikat barometre barut barınak barış basamak basketbol
baskül baskı baston basın batik batı bavul bayan bayat baykuş bayrak bayrakçı bayram bayramlık bayır
bazlama bağ bağlam bağlantı baş başak başarı başkent başlık bebek beceri becerikli bekar bekleme
bekçi belde belge belgesel bellek benek beniz benzin benzinlik berber berrak beste beton beyaz beyin
beyit bez bezelye beşgen beşik biber biberon bilardo bilet bilezik bilge bilgi bilgisayar bilim
bilmece bilye bilyeli bina binbaşı binicilik birlik bisiklet bisküvi bitişik bitki biyoloji bizon
biçerdöver blok bluz bobin bodrum bohça bolero bolluk bonbon boncuk bonfile borsa boru bostan bot
botanik boy boya boyacı boyalı boynuz boyoz boyun bozkurt bozkır bozuk boğa boğaz boğaziçi boşluk
bröve buhar bukalemun bukle bulamaç bulaşık bulgur bulmaca bulut bulvar burgu buruk burun burç buz
buzdağı buzdolabı buzlu buzul buğday buğu böbrek böcek bölge bölüm börek börülce böğür böğürtlen
büfe bükme bülbül bülten büro bütçe bütün büyük bıldırcın bıyık bıçak bıçkı cacık cadde caka cam
cambaz camekan cami canavar cankurtaran canlı ceket cennet cep cephe cesaret cetvel cevher ceviz
ceylan cezve cilalı cilt ciltli cimnastik cips ciro civciv coğrafya coşku cuma cumartesi cumba
cömert cüce cümle cüzdan cırcır cıvata daire dakika dal dalga dalgıç dalyan dalış dama damacana
damak damat damga damla dana dans dantel dantelli darbuka davetiye davul dayanak dayı dağ dağcı
dağcılık dede defile defne defter defterdar deha dekor delik demet demir demirci demlik denge deniz
denizci depo dere dergi derin derya desen destan deste destek detay dev deve devekuşu devir devlet
devre değer değirmen değirmenci değnek dikdörtgen dikenli dikiş dikkat dil dilek dilekçe dilim
dinamo dinazor dinlence dinleyici diploma direk direksiyon dirsek divan diyar dizi dizüstü diş dişli
dişçi doksan doktor dokuma dokuz dolap dolma dolmuş dolu dolunay domates dondurma dondurmacı
dondurucu doruk dorukta dost doygun dozer doğa doğan doğu doğum duman durak duvak duvar duvarcı
duygu duyuru dönem dönence döner dört dörtgen döviz döşek düdük düdüklü dükkan dülger dümen dünya
dünür dürbün dürüst düz düzen düzlük düğme düğün düş ebegümeci ebru ecdat ecza eczacı eczane efe
efsane efsun egzersiz ejderha ekim ekin ekip ekmek ekmekçi ekonomi ekose ekran eksen ekspres ekvator
elbise eldiven elek elektrik elma elmacık elmalı elmas elçi elçilik emanet emek emektar emir emzik
endüstri enerji engel enginar enstrüman envanter erguvan erik erişte erkan erkek erken erkenci erzak
esans esin esinti eskiz esmer esnaf esnek etek etiket etkinlik evcil evlat evrak evren eyalet eyer
ezgi eğitim eşarp eşik eşya fabrika fakülte falez fanila fanus fare fasulye fasıl fatura fayans
fayton fener feribot fesleğen fidan fidanlık fide fikir fil fildişi filika filiz film filozof fincan
fiske fiskos fiyat fiyonk fizik fizikçi fiş flamingo flüt fokur folklor form fosfor fosil fotoğraf
fotoğrafçı fren fular futbol futbolcu fötr fındık fırtına fırça fırın fıskiye fıstık fıçı gaga
galeri galon gamze garaj gardırop garson gaz gazel gazete gazeteci gazoz gece gelecek gelin gelincik
gemi gemici genelge genç geometri gerdan gerdanlık gergedan gergef gerçek geyik gezegen gezgin gezi
gezinti geçit gidon giriş gitar gitarist giyim giysi gizem gofret gondol gram gramer greyfurt gurbet
gurbetçi gurur gök gökbilim gökdelen gökkuşağı göktaşı gökyüzü gökçe göl gölcük gölet gölge gömlek
gönül göz gözcü gözde gözlemci gözleme gözlük göçebe göçmen göğüs gübre güdü güfte gül gülbahar
gülsuyu gülüş gümrük gümüş gün günebakan güney güneş günlük gür gürgen gürültü güven güvenlik
güvercin güz güzergah güç güğüm haber hadise hafta haftalık hafız hakem hal hala halat halay halka
halı hamak hamal hamam hamsi hamur hane hançer hardal harf harita harman harmanı harç hasat hasır
hatıra hava havacı havai havan havlu havuz havuç hayal hayalet hayalperest hayat hayvan hayvanat
hazine haziran hazır hece hedef hediye hediyelik hekim helva hemşehri hemşire hendek hentbol hesap
heves heybe heykel heykeltıraş hikaye hil hilal hindi hindiba hipodrom hiyerarşi hoca hoparlör horon
horoz hostes hoşaf hurda hurma huzur huzurlu hıyar hız hızma hızır ibrik ihracat ihtiyar ikindi ikiz
iklim ilaç ilaçlı ilham ilim ilkbahar ilke ilkokul ilmek ilçe imece imza incelik inci incik incir
indirim inek insan inşaat ipek iplik irmik isim iskambil iskele iskemle ispinoz istakoz istasyon
istiridye itfaiye iyi izci izlence izmarit içecek iğde iğne işaret işaretçi işlem işçi işçilik
jaguar jakuzi jeneratör jeoloji jeton jilet jimnastik jöle jüri kabak kabartma kabile kabin kablo
kabuk kadeh kader kadife kadran kadın kafa kafes kafeterya kahkaha kahraman kahvaltı kahve kakao
kalabalık kalamar kaldıraç kaldırım kale kalem kalemlik kalkan kalorifer kalp kalıp kamelya kamera
kamp kamyon kamyonet kamış kanal kanarya kanat kandil kanepe kanguru kantar kantin kanun kanyon
kanıt kapak kaplan kaplumbağa kaplıca kaptan kapı kapıcı kar kara karabaş karabiber karafatma
karamel karanfil karargah kardan kardelen kardeş kareli karga kargo karides karnabahar karnaval
karpuz kartal karton karyola karınca kasaba kasap kase kasnak kasırga kat katalog katran katır kavak
kavanoz kavuk kavun kavşak kaya kayak kayakçı kaydırak kaymak kaynak kayık kayın kayınpeder kayısı
kaz kazak kazan kazma kaçak kağıt kaşar kaşkol kaşık kebap kediotu kehribar kekik keklik kelebek
kelime keman kemancı kemençe kemer kemik kenar kent kepek kepenk kepçe kertenkele kervan kervansaray
kese keski kestane keten keçe keçi keçiboynuzu keşif keşkül kibar kibrit kiler kilim kilise kilit
kimlik kimya kimyager kira kiraz kireç kirpi kitap kitaplık kitapçı klarnet klavye koala kokoreç
kokteyl kol kolej kolonya koltuk kolye komedi komşu konak konferans konfeti konser konserve kontrol
koordinat kornet korsan koru kostüm kovan kovboy koyun koza kozalak koç koçbaşı koşu koşucu kraker
kral kraliçe kravat krem krepe kristal kulak kulaklık kule kulübe kum kumanda kumaş kumbara kumpas
kumru kumsal kundak kundura kunduz kupa kurabiye kuraklık kurdele kurt kuru kurşun kutu kutup kuyruk
kuyu kuyumcu kuzey kuzgun kuzine kuzu kuş kuşburnu kuşkonmaz köfte köfteci köken köknar kömür
kömürlük köpek köpekbalığı köprü köprücük köpük körfez köstebek köy köşe küf küheylan kükürt külah
kültür küme kümes küpe küpeşte küre kürek kütük kütüphane küçük kılavuz kınalı kıraathane kırlangıç
kısrak kıyafet kızak kızılcık laboratuvar lacivert lahana lahmacun lale lamba lastik lavabo lavanta
lavaş leblebi levrek leylak leylek lezzet leğen lider lif liman limon limonata lira lise lokanta
lokma lokomotif lokum lunapark lüfer lüle madalya madalyon maden madenci mahalle mahsul makarna
makas maket makine mama manav mandal mandalina mandıra mangal manolya mantar mantı manzara marangoz
maraton marmelat martı marul marş masa masaj masal masaüstü masraf masör matbaa matematik matkap
mavi maydanoz maymun mayo mayıs mazgal mazı mağara mağaza meclis mecmua medeniyet mehtap mekik
mektup melek melez melodi memur mendil menekşe menengiç menteşe menzil mera mercan mercimek merdane
merdiven merkez mermer mersin mesafe mesaj mesire mesken meslek metre metro mevsim meydan meyve meze
mezun mezura meşale meşe midye mihenk mihver mikrofon mikroskop mikser milföy millet mimar mimoza
minare minder mineral miras misafir misafirhane misket mizah miğfer mobilya model motor mozaik
muhabbet muhabbetkuşu muhallebi muhtar mum mumya musluk mutfak muz muşmula mücevher müdür mühendis
mürekkep mürver müze müzik müzisyen mısır nadir nakkaş nakış nalbant nalbur nalın nam nane nar
narenciye nargile navlun nazar nazik nebat nefes nehir nem nergis nesil nesne neşe nilüfer nisan
nişasta nohut not nota numara numune nöbet obje ocak ocakbaşı oda odun oduncu oklava okul okulöncesi
okur okyanus olimpiyat olta omlet omuz onbaşı onur orak orkestra orkide orkinos orman ormancı orta
ortak otel otoban otobüs otomobil oya oyma oyun oyuncak oyuncu ozan padişah pafta paket palamut
palmiye palto pamuk pamuklu panayır pancar pandispanya pano pansiyon pantolon papatya papağan papyon
para paraşüt parfüm park parke parmak parmaklık parsel pasaport paspas pasta pastane pastırma
patates patika patlıcan pazar pazarcı pazartesi pazen paça paşa pehlivan pekmez pelerin pelikan
pelin pelit pencere penguen perde pergel peri peron pervane pervaz perşembe pestil peynir peçe
peçete peşkir pide pijama pikap pilav pilot pinpon pipet pipo piramit pirinç pist piyano pişmaniye
plaj plaka plaket planet polat polis portakal posta postacı pota poyraz poğaça pranga prens pudra
pul pullu pusu pusula püre pınar pırasa radyo raf rafadan rahat rakam raket rampa rasat rasathane
ray rehber reklam renk renkli resim resimli ressam reyhan reçel reçete rodeo roman romörk rota rozet
ruh rulo rüya rüzgar rıhtım saat saatçi sabah sabahçı saban sabun sabunluk sabır safir saha sahaf
sahan sahil sahne sahra saka sakal saklambaç saksı sakız salamura salata salep salkım salon
salyangoz salça salı salıncak saman samanyolu sanat sancak sandal sandalye sandık santral sapsarı
saray sardalye sarkaç sarmal sarmaşık sarmısak sarnıç sarı sarımsak satranç satır savan savaşçı
sayfa sayı saz sazan saç sağanak sağlık sebze seccade sedef sedefli sedir sedye sefa sefer seher
sehpa sekiz sekreter selam sele semaver sembol semt sendika sepet sepya seramik serap sergi serin
sermaye serpme sert serçe ses sevgi seyahat seyirci sihir silgi simit simitçi sincan sincap sinek
sinema sinyal sirke sirkeli sis sisli sitem siyah soba sofra sohbet sokak solist somun son sonat
sonbahar soru sorumluluk sos soy soyadı soylu soğan soğuk spiker spor stadyum sucuk sufle sulak
sulama sultan sulu sumak sunucu suret susam söz sözlük söğüt söğüş süpürge sürahi sürgü sürmeli sürü
süs süslü süt sütlaç sütun sıcak sıcaklık sıfır sıhhiye sınav sınıf sınır sıra sırt sırça sırık
sığırcık tabak tabaka tabela tablet tabure taflan tahin taht tahta tahıl takunya takvim takım talaş
tambur tamir tamirci tandır tane tanker tapınak tarak tarhana tarif tarih tarla tartı tarçın tasarı
tatil tatlı tava tavan tavla tavuk tavuskuşu tavır tavşan tayfa taze taş taşra tebeşir tekerlek
tekir tekne teknisyen tekstil tel telefon televizyon telgraf temmuz tencere tenha tenis tepe tepsi
terazi tercüman tereyağı terlik terzi tesis teyp teyze tezgah tilki tirit tiyatro tohum toka tombala
tombul tomurcuk top topaç toprak topuk topuz torba tornavida tortu toz trafik trampet tramvay tren
tribün tulum tulumba turna turp turta turunç turşu tutam tutkal tutku tuz tuğla tören tüccar tüfek
tümsek tünel türev türkü tütsü tüy ucuz ufak ufuk ulak ulus umman umut uskumru usta ustabaşı uydu
uyku uzay uzman uzun uçak uçurtma uçurum uğur vadi vagon vaha vakıf vali valiz vanilya vantilatör
vapur vardiya varil vasıta vatan vazo vecize vergi vezir vezne vida villa vinç vitamin vitrin
viyolonsel vişne voleybol yaban yabani yabanmersini yadigar yaka yakut yalak yaldız yalı yamaç yankı
yapboz yaprak yapı yarasa yarım yarımada yarış yasemin yassı yastık yatak yatırım yay yayla yayık
yayın yaz yazar yazı yazıcı yağ yağmur yağmurluk yaşam yedek yel yelek yelken yelkovan yelpaze yemek
yemekhane yemiş yemlik yenge yengeç yeni yer yeşil yeşilbaş yeşillik yiğit yokuş yol yolcu yonca
yorgan yorum yosun yoğurt yufka yumak yumurta yumuşak yunus yurt yuva yuvarlak yük yüksek yürek yüz
yüzbaşı yüzme yüzük yıl yılan yıldırım yıldız yılkı zafer zakkum zaman zambak zanaat zar zarf zebra
zeki zemin zencefil zerdali zerre zeytin zeytinlik zeytinyağı zil zincir zindan zirve ziyaret zurna
zümrüt zürafa çaba çadır çadırcı çakal çakmak çakıl çalgı çalgıcı çalı çalıkuşu çamaşır çamaşırhane
çamlık çamur çan çanak çanta çapa çapak çark çarık çarşaf çarşamba çarşı çatal çatlak çatı çay
çaydanlık çaylak çayır çağ çağla çağlayan çağrı çekirdek çekirge çekiç çekmece çelenk çelik çeltik
çember çene çerez çerçeve çete çevirmen çevre çeyiz çeyrek çeşit çeşme çift çiftlik çiftçi çikolata
çilek çim çimen çini çinko çivi çivit çiy çizgi çizik çizim çizme çiçek çiçekçi çiğ çiğdem çoban
çocuk çorap çorba çoğunluk çubuk çuha çukur çuval çökelek çöl çömlek çömlekçi çörek çörekotu çıkrık
çıkın çıkış çınar çınaraltı çıngırak çıra çırak ödül ölçek ölçü ömür öncü önder önlük ördek ören
örgü örnek örtü örümcek öykü özel özgür özlem öğle öğrenci öğretmen öğün ücra ücret ücretli ülke
ülker ünite üniversite ünlü üretici üstat ütü üvez üzengi üzüm üçgen ıhlamur ılgın ılıca ılık ırgat
ırmak ıslak ıslık ıspanak ıssız ızgara ışık ışıldak şadırvan şafak şahin şahit şair şakayık şal
şalgam şamandıra şamdan şampiyon şampuan şantiye şapka şarkı şato şebboy şebek şebeke şefkat şeftali
şehir şehriye şehzade şeker şekerci şekil şelale şemsiye şenlik şerbet şerit şezlong şifre şimdi
şimşek şimşir şirin şirket şişe şofben şoför şura şöhret şölen şövalye
`.trim().split(/\s+/);

export default words;
