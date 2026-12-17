<?php
// Geçici e-posta ve yinelenen Gmail adresi (17 Ara 2026, Volkan: «email generatorleri ile üye olunmasın»).
// Karar burada VERİLMEZ: işaret imzalı bilete yazılır, Studio yalnız YENİ hesap açılırken bakar. Böylece var olan üyenin şifre
// yenilemesi etkilenmez ve «bu adres üye mi» sorusunun cevabı yalnız o posta kutusuna gelen kodu yazana görünür.
// Listeler yalnız alan adı satırıdır (gecici_alan.txt: github.com/disposable-email-domains, CC0; gecici_mx.txt: kendi ölçümümüz);
// güncelleme elle: stüdyo deposunda sunucu/disari/gecici_alan_guncelle.py. Sunucu liste için dışarıya hiç bağlanmaz.
declare(strict_types=1);
if (basename($_SERVER['SCRIPT_FILENAME'] ?? '') === 'gecici.php') { http_response_code(404); exit; }

// Büyük sağlayıcılar: yanlış bir liste satırı kimseyi kilitlemesin; DNS'e de sorulmaz.
const SAGLAM_ALAN = ['gmail.com', 'googlemail.com', 'outlook.com', 'outlook.com.tr', 'hotmail.com', 'hotmail.com.tr', 'hotmail.co.uk', 'hotmail.de',
    'hotmail.fr', 'live.com', 'msn.com', 'windowslive.com', 'yahoo.com', 'yahoo.com.tr', 'yahoo.co.uk', 'yahoo.de', 'yahoo.fr', 'ymail.com', 'rocketmail.com',
    'icloud.com', 'me.com', 'mac.com', 'yandex.com', 'yandex.com.tr', 'yandex.ru', 'ya.ru', 'proton.me', 'protonmail.com', 'pm.me', 'mynet.com',
    'superonline.com', 'ttmail.com', 'turk.net', 'aol.com', 'gmx.com', 'gmx.de', 'gmx.net', 'web.de', 'zoho.com', 'tutanota.com', 'tuta.com', 'fastmail.com', 'hey.com', 'mail.ru',
    'odyobuk.com', 'seslendirmeevi.com.tr', 'seslendirmeevi.com'];

/** Alan adı ve üstleri: a.b.c.com → [a.b.c.com, b.c.com, c.com]. */
function alan_ustleri(string $alan): array {
    $p = explode('.', strtolower(rtrim($alan, '.'))); $u = [];
    for ($i = 0; $i < count($p) - 1; $i++) { $u[] = implode('.', array_slice($p, $i)); }
    return $u;
}

/** Liste dosyası → [alan => true]. Yalnız alan adı biçimindeki satırlar alınır; dosya yoksa boş (üyelik durmaz, günlüğe yazılır). */
function alan_listesi(string $dosya): array {
    static $b = [];
    if (!isset($b[$dosya])) {
        $s = @file(__DIR__ . '/' . $dosya, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($s === false) { error_log("odyobuk-deneme: liste okunamadı: $dosya"); $s = []; }
        $b[$dosya] = array_fill_keys(preg_grep('/^[a-z0-9-]+(\.[a-z0-9-]+)+$/', $s), true);
    }
    return $b[$dosya];
}

function listede(string $alan, string ...$dosyalar): bool {
    foreach (alan_ustleri($alan) as $u) {
        foreach ($dosyalar as $d) { if (isset(alan_listesi($d)[$u])) { return true; } }
    }
    return false;
}

/** DNS: kayıt listesi; kesin «yok» ise []; cevap alınamadıysa (zaman aşımı, sunucu hatası, işlev kapalı) null. */
function dns_sor(string $alan, string $tur): ?array {
    try { return dns_sor_ham($alan, $tur); }
    catch (Throwable $e) { error_log('odyobuk-deneme: dns: ' . $e->getMessage()); return null; }   // denetim hiçbir zaman üyeliği durdurmaz
}

function dns_sor_ham(string $alan, string $tur): ?array {
    $sahte = ayar()['dns_sahte'] ?? null;                  // yalnız yerel sınama
    if (is_array($sahte)) { return array_key_exists("$tur $alan", $sahte) ? $sahte["$tur $alan"] : []; }
    if (!function_exists('dns_get_record')) { return null; }
    if (function_exists('putenv')) { @putenv('RES_OPTIONS=timeout:2 attempts:1'); }   // yanıtsız DNS üyeliği bekletmesin; hosting bu işlevi kapatmış olabilir
    $r = @dns_get_record($alan . '.', ['MX' => DNS_MX, 'A' => DNS_A, 'AAAA' => DNS_AAAA][$tur]);
    if ($r === false) { return null; }
    return array_map(fn(array $x): string => strtolower(rtrim((string)($x['target'] ?? $x['ip'] ?? $x['ipv6'] ?? ''), '.')), $r);
}

/** Posta sunucuları; «localhost» ve boş (RFC 7505: posta kabul etmez) sayılmaz. null: bilinmiyor. */
function mx_sunuculari(string $alan): ?array {
    $m = dns_sor($alan, 'MX');
    return $m === null ? null : array_values(array_filter($m, fn(string $h): bool => $h !== '' && $h !== 'localhost'));
}

function eposta_alani(string $norm): string { return substr($norm, strrpos($norm, '@') + 1); }

function saglam(string $alan): bool { return (bool)array_intersect(alan_ustleri($alan), SAGLAM_ALAN); }

/** Bu alana posta hiç ulaşamaz (MX de adres de kesin olarak yok): kod da gidemez, üye olup olmamasından bağımsız aynı cevap. */
function posta_ulasmaz(string $norm): bool {
    $alan = eposta_alani($norm);
    return !saglam($alan) && mx_sunuculari($alan) === [] && dns_sor($alan, 'A') === [] && dns_sor($alan, 'AAAA') === [];
}

/** Yeni hesap açılamayacak adres: geçici posta alanı, MX'i olmayan alan ya da MX'i geçici posta sunucusuna giden alan. */
function gecici_eposta(string $norm): bool {
    $alan = eposta_alani($norm);
    if (saglam($alan)) { return false; }
    if (listede($alan, 'gecici_alan.txt')) { return true; }
    $mx = mx_sunuculari($alan);
    if ($mx === null) { return false; }                    // DNS cevap vermedi: geçer
    if (!$mx) { return true; }
    foreach ($mx as $h) { if (!saglam($h) && listede($h, 'gecici_alan.txt', 'gecici_mx.txt')) { return true; } }
    return false;
}

/** Aynı Gmail kutusunun başka yazılışlarının kimlikleri (noktasız hâli + kayıtlarımızdaki yazılışlar). Adresin kendi kimliği
 *  DEĞİŞMEZ (eski üyeler); bunlar yalnız yeni hesapta karşılaştırılır. Gmail dışında boş. */
function ikiz_kimlikler(string $norm): array {
    [$yerel, $alan] = [substr($norm, 0, (int)strrpos($norm, '@')), eposta_alani($norm)];
    if (!in_array($alan, ['gmail.com', 'googlemail.com'], true)) { return []; }
    $duz = str_replace('.', '', $yerel); $k = [kimlik("$duz@gmail.com")];
    $s = db()->prepare("SELECT eposta FROM deneme_kisi WHERE REPLACE(eposta, '.', '') IN (?, ?) ORDER BY id LIMIT 8");
    $s->execute(["$duz@gmailcom", "$duz@googlemailcom"]);
    foreach ($s->fetchAll() as $r) { $k[] = kimlik($r['eposta']); }
    return array_values(array_diff(array_unique($k), [kimlik($norm)]));
}

/** Adresin bileti: işaret yoksa bugünkü v1, varsa v2 (Studio yalnız yeni hesapta bakar). */
function kisi_bileti(string $norm): string {
    try { return bilet(kimlik($norm), gecici_eposta($norm), ikiz_kimlikler($norm)); }
    catch (Throwable $e) { error_log('odyobuk-deneme: geçici adres denetimi: ' . $e->getMessage()); return bilet(kimlik($norm)); }
}
