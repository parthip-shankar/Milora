<?php
// Milora Makeovers: gallery API.
//  - GET  (no params)  : public, returns the gallery as JSON for the website.
//  - POST action=...   : admin actions used by the Admin panel on the website
//                        (status, setup, login, logout, list, upload, delete, passwd).
const DATA = __DIR__ . '/data';
const UP   = __DIR__ . '/uploads';
const CATS = ['Bridal', 'Engagement', 'Party', 'Hair', 'Saree'];

function gallery() { $f = DATA . '/gallery.json'; $a = is_file($f) ? json_decode((string)file_get_contents($f), true) : []; return is_array($a) ? $a : []; }
function save_gallery($a) { file_put_contents(DATA . '/gallery.json', json_encode(array_values($a)), LOCK_EX); }
function out($arr, $code = 200) { http_response_code($code); header('Content-Type: application/json; charset=utf-8'); header('Cache-Control: no-store'); echo json_encode($arr); exit; }

// ---------- Public gallery ----------
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-cache');
    $res = [];
    foreach (gallery() as $g) {
        if (!isset($g['file'], $g['cat'])) continue;
        $res[] = ['id' => $g['id'], 'url' => 'uploads/' . $g['file'], 'cat' => $g['cat'], 'caption' => $g['caption'] ?? '', 'ts' => (int)($g['ts'] ?? 0)];
    }
    echo json_encode($res);
    exit;
}

// ---------- Admin actions ----------
header('X-Content-Type-Options: nosniff');
header('X-Robots-Tag: noindex, nofollow');
ini_set('session.use_strict_mode', '1');
ini_set('session.gc_maxlifetime', '1209600');
session_name('milora_admin');
session_set_cookie_params(['lifetime' => 1209600, 'httponly' => true, 'samesite' => 'Strict', 'secure' => !empty($_SERVER['HTTPS'])]);
session_start();
if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(16));

function cfg() { $f = DATA . '/config.php'; return is_file($f) ? (array)include $f : []; }
function save_cfg($hash) { file_put_contents(DATA . '/config.php', "<?php\nreturn " . var_export(['hash' => $hash], true) . ";\n", LOCK_EX); }
function att_file() { return DATA . '/attempts.php'; }
function att_load() { $f = att_file(); return is_file($f) ? (array)include $f : []; }
function att_save($a) { file_put_contents(att_file(), "<?php\nreturn " . var_export($a, true) . ";\n", LOCK_EX); }
function ipkey() { return hash('sha256', ($_SERVER['REMOTE_ADDR'] ?? '') . '|milora'); }
function locked_for() { $a = att_load(); $k = ipkey(); return (isset($a[$k]['until']) && $a[$k]['until'] > time()) ? $a[$k]['until'] - time() : 0; }
function att_fail() { $a = att_load(); $k = ipkey(); $n = ($a[$k]['n'] ?? 0) + 1; $a[$k] = ['n' => $n, 'until' => $n >= 5 ? time() + 900 : 0]; if ($n >= 5) $a[$k]['n'] = 0; att_save($a); }
function att_clear() { $a = att_load(); unset($a[ipkey()]); att_save($a); }

function public_item($g) { return ['id' => $g['id'], 'url' => 'uploads/' . $g['file'], 'cat' => $g['cat'], 'caption' => $g['caption'] ?? '', 'ts' => (int)($g['ts'] ?? 0)]; }

function save_image(array $f) {
    if (($f['error'] ?? 1) !== UPLOAD_ERR_OK || $f['size'] > 15 * 1024 * 1024 || !is_uploaded_file($f['tmp_name'])) return null;
    $info = @getimagesize($f['tmp_name']);
    if (!$info || !in_array($info[2], [IMAGETYPE_JPEG, IMAGETYPE_PNG, IMAGETYPE_WEBP], true)) return null;
    $base = bin2hex(random_bytes(10));
    if (!function_exists('imagecreatetruecolor')) {
        $ext = [IMAGETYPE_JPEG => 'jpg', IMAGETYPE_PNG => 'png', IMAGETYPE_WEBP => 'webp'][$info[2]];
        return move_uploaded_file($f['tmp_name'], UP . "/$base.$ext") ? "$base.$ext" : null;
    }
    $src = $info[2] === IMAGETYPE_JPEG ? @imagecreatefromjpeg($f['tmp_name']) : ($info[2] === IMAGETYPE_PNG ? @imagecreatefrompng($f['tmp_name']) : @imagecreatefromwebp($f['tmp_name']));
    if (!$src) return null;
    if ($info[2] === IMAGETYPE_JPEG && function_exists('exif_read_data')) {
        $ex = @exif_read_data($f['tmp_name']);
        $o = $ex['Orientation'] ?? 1;
        if ($o == 3) $src = imagerotate($src, 180, 0); elseif ($o == 6) $src = imagerotate($src, -90, 0); elseif ($o == 8) $src = imagerotate($src, 90, 0);
    }
    $w = imagesx($src); $h = imagesy($src); $m = 1800;
    if (max($w, $h) > $m) { $r = $m / max($w, $h); $nw = (int)round($w * $r); $nh = (int)round($h * $r); } else { $nw = $w; $nh = $h; }
    $dst = imagecreatetruecolor($nw, $nh);
    imagefill($dst, 0, 0, imagecolorallocate($dst, 255, 255, 255));
    imagecopyresampled($dst, $src, 0, 0, 0, 0, $nw, $nh, $w, $h);
    return imagejpeg($dst, UP . "/$base.jpg", 85) ? "$base.jpg" : null;
}

$act = (string)($_POST['action'] ?? '');
$cfg = cfg();
$isSetup = isset($cfg['hash']);
$authed = !empty($_SESSION['ok']) && $isSetup;

if ($act === 'status') out(['setup' => $isSetup, 'authed' => $authed, 'csrf' => $_SESSION['csrf'], 'cats' => CATS]);

if (!hash_equals($_SESSION['csrf'], (string)($_POST['csrf'] ?? ''))) out(['ok' => false, 'error' => 'Session expired. Please close the panel and open it again.'], 400);

function login_ok() { session_regenerate_id(true); $_SESSION['ok'] = 1; $_SESSION['csrf'] = bin2hex(random_bytes(16)); }

if ($act === 'setup') {
    if ($isSetup) out(['ok' => false, 'error' => 'A password is already set.'], 400);
    $p = (string)($_POST['pw'] ?? '');
    if (strlen($p) < 10) out(['ok' => false, 'error' => 'Use at least 10 characters.']);
    if ($p !== (string)($_POST['pw2'] ?? '')) out(['ok' => false, 'error' => 'The two passwords do not match.']);
    save_cfg(password_hash($p, PASSWORD_DEFAULT)); login_ok();
    out(['ok' => true, 'csrf' => $_SESSION['csrf']]);
}
if ($act === 'login') {
    if (!$isSetup) out(['ok' => false, 'error' => 'No password set yet.'], 400);
    if ($w = locked_for()) out(['ok' => false, 'error' => 'Too many attempts. Try again in ' . ceil($w / 60) . ' minute(s).'], 429);
    if (password_verify((string)($_POST['pw'] ?? ''), $cfg['hash'])) { att_clear(); login_ok(); out(['ok' => true, 'csrf' => $_SESSION['csrf']]); }
    att_fail(); usleep(600000);
    out(['ok' => false, 'error' => 'Incorrect password.'], 401);
}

if (!$authed) out(['ok' => false, 'error' => 'Please log in.', 'login' => true], 401);

switch ($act) {
    case 'logout':
        $_SESSION = []; session_destroy(); out(['ok' => true]);
    case 'list':
        out(['ok' => true, 'items' => array_map('public_item', array_reverse(gallery()))]);
    case 'upload':
        $cat = in_array($_POST['cat'] ?? '', CATS, true) ? $_POST['cat'] : 'Bridal';
        $cap = trim((string)($_POST['caption'] ?? '')); $cap = function_exists('mb_substr') ? mb_substr($cap, 0, 80) : substr($cap, 0, 80);
        $fn = isset($_FILES['photo']) ? save_image($_FILES['photo']) : null;
        if (!$fn) out(['ok' => false, 'error' => 'That file could not be used (only JPG, PNG or WEBP photos).']);
        $g = gallery(); $item = ['id' => bin2hex(random_bytes(6)), 'file' => $fn, 'cat' => $cat, 'caption' => $cap, 'ts' => time()];
        $g[] = $item; save_gallery($g);
        out(['ok' => true, 'item' => public_item($item)]);
    case 'delete':
        $id = (string)($_POST['id'] ?? ''); $keep = []; $found = false;
        foreach (gallery() as $x) {
            if ($x['id'] === $id) { $found = true; if (preg_match('/^[a-f0-9]{20}\.(jpg|png|webp)$/', $x['file'])) @unlink(UP . '/' . $x['file']); }
            else $keep[] = $x;
        }
        if ($found) save_gallery($keep);
        out(['ok' => $found, 'error' => $found ? null : 'Photo not found.']);
    case 'passwd':
        $p = (string)($_POST['pw'] ?? '');
        if (!password_verify((string)($_POST['old'] ?? ''), $cfg['hash'])) out(['ok' => false, 'error' => 'Current password is wrong.']);
        if (strlen($p) < 10) out(['ok' => false, 'error' => 'Use at least 10 characters.']);
        if ($p !== (string)($_POST['pw2'] ?? '')) out(['ok' => false, 'error' => 'The two new passwords do not match.']);
        save_cfg(password_hash($p, PASSWORD_DEFAULT)); out(['ok' => true]);
}
out(['ok' => false, 'error' => 'Unknown action.'], 400);
