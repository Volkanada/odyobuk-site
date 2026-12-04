<?php
// Odyobuk Studio bildirim e-postaları (5 Ara 2026, Volkan: sunucular bakımdan dönünce «yeniden açık» e-postası).
// Yalnız stüdyo sunucusu çağırır (VPS'teki kapı, kod deposunda web/bakim.py): POST, gövde JSON {v, sablon, alici, zaman, rastgele},
// başlık X-Odyobuk-Imza = hex(HMAC-SHA256(ayar 'bildirim_sir', ham gövde)). Gövdede kitap / metin / ses / hesap adı yok; konu ve
// metin burada, şablon kimliğine göre (gelen istekten e-postaya yalnız alıcı adresi girer). Gönderim sitedeki posta_gonder() ile.
// Ayarda 'bildirim_sir' yoksa uç kapalı (404). Zaman ±5 dk, rastgele değer tek kullanım (10 dk), alıcı başına günde 3,
// saatte toplam 300 e-posta.
declare(strict_types=1);
require __DIR__ . '/ortak.php';

const BILDIRIM_SABLON = [
    'acildi' => ['Odyobuk Studio yeniden açık',
        "Merhaba,\n\nOdyobuk Studio yeniden açık; analiz yapabilirsiniz. Bakım sırasında başlattığınız analiz kendiliğinden başlar; "
        . "başlamadıysa stüdyoda «Analiz et» ile yeniden başlatabilirsiniz.\n\n%s\n\nSeslendirme Evi\n"],
];

function bildirim_cevap(int $kod, bool $ok): never {
    http_response_code($kod);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode(['ok' => $ok]);
    exit;
}

$sir = (string)(ayar()['bildirim_sir'] ?? '');
if (strlen($sir) < 32) { http_response_code(404); exit; }
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') { bildirim_cevap(405, false); }
$govde = (string)file_get_contents('php://input', false, null, 0, 4097);
if ($govde === '' || strlen($govde) > 4096) { bildirim_cevap(400, false); }
$imza = strtolower((string)($_SERVER['HTTP_X_ODYOBUK_IMZA'] ?? ''));
if (!hash_equals(hash_hmac('sha256', $govde, $sir), $imza)) { error_log('odyobuk-bildirim: imza tutmadı'); bildirim_cevap(403, false); }
$d = json_decode($govde, true);
if (!is_array($d) || ($d['v'] ?? null) !== 1) { bildirim_cevap(400, false); }
$zaman = $d['zaman'] ?? null;
if (!is_int($zaman) || abs(time() - $zaman) > 300) { bildirim_cevap(403, false); }
$rastgele = (string)($d['rastgele'] ?? '');
$sablon = (string)($d['sablon'] ?? '');
$alici = trim((string)($d['alici'] ?? ''));
if (!preg_match('/^[0-9a-f]{16,64}$/', $rastgele) || !isset(BILDIRIM_SABLON[$sablon]) || !eposta_gecerli($alici)) {
    bildirim_cevap(400, false);
}
temizle();
if (!kv_al("bildirim_r|$rastgele", 600)) { bildirim_cevap(409, false); }          // aynı istek ikinci kez
$oz = ozet(ayar()['ozet_tuzu'], 'e|' . eposta_norm($alici));
if (!hiz('bildirim_e', $oz, 86400, 3) || !hiz('bildirim_genel', 'hepsi', 3600, 300)) { bildirim_cevap(429, false); }
[$konu, $metin] = BILDIRIM_SABLON[$sablon];
if (!posta_gonder($alici, $konu, sprintf($metin, rtrim((string)ayar()['studio_url'], '/')))) {
    error_log('odyobuk-bildirim: e-posta gönderilemedi');
    bildirim_cevap(502, false);
}
bildirim_cevap(200, true);
