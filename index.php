<?php
// Milora Makeovers: admin panel (login, add/remove gallery photos, change password)
const DATA = __DIR__ . '/../data';
const UP   = __DIR__ . '/../uploads';
const CATS = ['Bridal', 'Engagement', 'Party', 'Hair', 'Saree'];

header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('X-Robots-Tag: noindex, nofollow');
header('Referrer-Policy: same-origin');
header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'");
header('Cache-Control: no-store');

ini_set('session.use_strict_mode', '1');
session_name('milora_admin');
session_set_cookie_params(['lifetime' => 0, 'httponly' => true, 'samesite' => 'Strict', 'secure' => !empty($_SERVER['HTTPS'])]);
session_start();
if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(16));

function e($s) { return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function cfg() { $f = DATA . '/config.php'; return is_file($f) ? (array)include $f : []; }
function save_cfg($hash) { file_put_contents(DATA . '/config.php', "<?php\nreturn " . var_export(['hash' => $hash], true) . ";\n", LOCK_EX); }
function gallery() { $f = DATA . '/gallery.json'; $a = is_file($f) ? json_decode((string)file_get_contents($f), true) : []; return is_array($a) ? $a : []; }
function save_gallery($a) { file_put_contents(DATA . '/gallery.json', json_encode(array_values($a)), LOCK_EX); }

// --- brute-force protection: 5 wrong passwords => 15 minute lock per IP
function att_file() { return DATA . '/attempts.php'; }
function att_load() { $f = att_file(); return is_file($f) ? (array)include $f : []; }
function att_save($a) { file_put_contents(att_file(), "<?php\nreturn " . var_export($a, true) . ";\n", LOCK_EX); }
function ipkey() { return hash('sha256', ($_SERVER['REMOTE_ADDR'] ?? '') . '|milora'); }
function locked_for() { $a = att_load(); $k = ipkey(); return (isset($a[$k]['until']) && $a[$k]['until'] > time()) ? $a[$k]['until'] - time() : 0; }
function att_fail() { $a = att_load(); $k = ipkey(); $n = ($a[$k]['n'] ?? 0) + 1; $a[$k] = ['n' => $n, 'until' => $n >= 5 ? time() + 900 : 0]; if ($n >= 5) $a[$k]['n'] = 0; att_save($a); }
function att_clear() { $a = att_load(); unset($a[ipkey()]); att_save($a); }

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
    if (max($w, $h) > $m) { $r = $m / max($w, $h); $nw = (int)round($w * $r); $nh = (int)round($h * $r); }
    else { $nw = $w; $nh = $h; }
    $dst = imagecreatetruecolor($nw, $nh);
    imagefill($dst, 0, 0, imagecolorallocate($dst, 255, 255, 255));
    imagecopyresampled($dst, $src, 0, 0, 0, 0, $nw, $nh, $w, $h);
    $ok = imagejpeg($dst, UP . "/$base.jpg", 85);
    return $ok ? "$base.jpg" : null;
}

$msg = ''; $err = '';
$cfg = cfg();
$authed = !empty($_SESSION['ok']) && isset($cfg['hash']);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $act = $_POST['action'] ?? '';
    if (!hash_equals($_SESSION['csrf'], (string)($_POST['csrf'] ?? ''))) { http_response_code(400); exit('Invalid request. Go back and reload the page.'); }
    if ($act === 'setup' && !isset($cfg['hash'])) {
        $p = (string)($_POST['pw'] ?? '');
        if (strlen($p) < 10) $err = 'Use at least 10 characters.';
        elseif ($p !== ($_POST['pw2'] ?? '')) $err = 'The two passwords do not match.';
        else { save_cfg(password_hash($p, PASSWORD_DEFAULT)); session_regenerate_id(true); $_SESSION['ok'] = 1; $_SESSION['csrf'] = bin2hex(random_bytes(16)); header('Location: ./'); exit; }
    } elseif ($act === 'login' && isset($cfg['hash'])) {
        if ($w = locked_for()) $err = 'Too many attempts. Try again in ' . ceil($w / 60) . ' minute(s).';
        elseif (password_verify((string)($_POST['pw'] ?? ''), $cfg['hash'])) { att_clear(); session_regenerate_id(true); $_SESSION['ok'] = 1; $_SESSION['csrf'] = bin2hex(random_bytes(16)); header('Location: ./'); exit; }
        else { att_fail(); usleep(600000); $err = 'Incorrect password.'; }
    } elseif ($authed) {
        if ($act === 'logout') { $_SESSION = []; session_destroy(); header('Location: ./'); exit; }
        if ($act === 'upload') {
            $cat = in_array($_POST['cat'] ?? '', CATS, true) ? $_POST['cat'] : 'Bridal';
            $cap = trim((string)($_POST['caption'] ?? '')); $cap = function_exists('mb_substr') ? mb_substr($cap, 0, 80) : substr($cap, 0, 80);
            $g = gallery(); $n = 0; $bad = 0;
            $files = $_FILES['photos'] ?? null;
            if ($files && is_array($files['name'])) {
                for ($i = 0; $i < min(count($files['name']), 20); $i++) {
                    $one = ['name' => $files['name'][$i], 'tmp_name' => $files['tmp_name'][$i], 'size' => $files['size'][$i], 'error' => $files['error'][$i]];
                    if ($one['error'] === UPLOAD_ERR_NO_FILE) continue;
                    $fn = save_image($one);
                    if ($fn) { $g[] = ['id' => bin2hex(random_bytes(6)), 'file' => $fn, 'cat' => $cat, 'caption' => $cap, 'ts' => time()]; $n++; } else $bad++;
                }
            }
            save_gallery($g);
            $msg = "$n photo(s) added." . ($bad ? " $bad file(s) skipped (only JPG, PNG or WEBP under 15 MB)." : '');
        } elseif ($act === 'delete') {
            $g = gallery(); $keep = [];
            foreach ($g as $x) {
                if ($x['id'] === ($_POST['id'] ?? '')) { if (preg_match('/^[a-f0-9]{20}\.(jpg|png|webp)$/', $x['file'])) @unlink(UP . '/' . $x['file']); }
                else $keep[] = $x;
            }
            save_gallery($keep); $msg = 'Photo removed.';
        } elseif ($act === 'passwd') {
            $p = (string)($_POST['pw'] ?? '');
            if (!password_verify((string)($_POST['old'] ?? ''), $cfg['hash'])) $err = 'Current password is wrong.';
            elseif (strlen($p) < 10) $err = 'Use at least 10 characters.';
            elseif ($p !== ($_POST['pw2'] ?? '')) $err = 'The two new passwords do not match.';
            else { save_cfg(password_hash($p, PASSWORD_DEFAULT)); $msg = 'Password changed.'; }
        }
    }
}
$authed = !empty($_SESSION['ok']) && isset(cfg()['hash']);
$csrf = $_SESSION['csrf'];
?><!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>Admin · Milora Makeovers</title>
<style>
*{box-sizing:border-box}body{margin:0;font:16px/1.6 system-ui,Segoe UI,Roboto,sans-serif;background:#fffcf7;color:#4a3024}
.wrap{max-width:900px;margin:0 auto;padding:24px 18px}h1{font:600 30px Georgia,serif;margin:0 0 4px}
.card{background:#fff;border:1px solid #efe3d1;border-radius:16px;padding:20px;margin:18px 0;box-shadow:0 8px 24px -20px rgba(74,48,36,.4)}
input,select{width:100%;padding:11px 12px;margin:6px 0;border:1px solid #e3d3bd;border-radius:8px;font:inherit;background:#fffefb;color:inherit}
button,.btn{background:#a9714a;color:#fff;border:0;border-radius:30px;padding:11px 24px;font:inherit;cursor:pointer}button.ghost{background:transparent;color:#a9714a;border:1px solid #c9a27a}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;justify-content:space-between}.msg{padding:10px 14px;border-radius:10px;background:#f3ead9;margin:12px 0}.err{background:#fbe4df;color:#8c2b1b}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:12px}.grid figure{margin:0}.grid img{width:100%;aspect-ratio:1;object-fit:cover;border-radius:10px;display:block}
.grid figcaption{font-size:12px;color:#8a7566;margin:4px 0}.grid button{padding:6px 14px;font-size:13px;background:#8c2b1b}
.login{max-width:380px;margin:12vh auto}small{color:#8a7566}
</style></head><body><div class="wrap">
<?php if (!isset($cfg['hash'])): ?>
 <div class="login card"><h1>Create admin password</h1><small>First-time setup. Choose a strong password (at least 10 characters).</small>
 <?php if ($err) echo '<div class="msg err">' . e($err) . '</div>'; ?>
 <form method="post"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="setup">
 <input type="password" name="pw" placeholder="New password" autocomplete="new-password" required><input type="password" name="pw2" placeholder="Repeat password" autocomplete="new-password" required>
 <button>Save and continue</button></form></div>
<?php elseif (!$authed): ?>
 <div class="login card"><h1>Admin login</h1><small>Milora Makeovers</small>
 <?php if ($err) echo '<div class="msg err">' . e($err) . '</div>'; ?>
 <form method="post"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="login">
 <input type="password" name="pw" placeholder="Password" autocomplete="current-password" required autofocus><button>Log in</button></form></div>
<?php else: $g = array_reverse(gallery()); ?>
 <div class="row"><div><h1>Gallery admin</h1><small>Add or remove photos shown in “Our Work”.</small></div>
 <div><a class="btn ghost" style="text-decoration:none;display:inline-block" href="../" target="_blank">View website</a>
 <form method="post" style="display:inline"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><button class="ghost" name="action" value="logout">Log out</button></form></div></div>
 <?php if ($msg) echo '<div class="msg">' . e($msg) . '</div>'; if ($err) echo '<div class="msg err">' . e($err) . '</div>'; ?>
 <div class="card"><h3 style="margin-top:0">Add photos</h3>
 <form method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="upload">
 <select name="cat"><?php foreach (CATS as $c) echo '<option>' . e($c) . '</option>'; ?></select>
 <input type="text" name="caption" maxlength="80" placeholder="Caption (optional)">
 <input type="file" name="photos[]" accept="image/jpeg,image/png,image/webp" multiple required>
 <button>Upload</button> <small>Up to 20 photos at a time. JPG, PNG or WEBP.</small></form></div>
 <div class="card"><h3 style="margin-top:0">Current photos (<?= count($g) ?>)</h3>
 <?php if (!$g) echo '<small>No photos yet.</small>'; ?>
 <div class="grid"><?php foreach ($g as $x): ?>
 <figure><img src="../uploads/<?= e($x['file']) ?>" alt="" loading="lazy"><figcaption><?= e($x['cat']) ?><?= $x['caption'] ? ' · ' . e($x['caption']) : '' ?></figcaption>
 <form method="post" onsubmit="return confirm('Remove this photo?')"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="delete"><input type="hidden" name="id" value="<?= e($x['id']) ?>"><button>Remove</button></form></figure>
 <?php endforeach; ?></div></div>
 <div class="card"><h3 style="margin-top:0">Change password</h3>
 <form method="post"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="passwd">
 <input type="password" name="old" placeholder="Current password" autocomplete="current-password" required>
 <input type="password" name="pw" placeholder="New password (10+ characters)" autocomplete="new-password" required>
 <input type="password" name="pw2" placeholder="Repeat new password" autocomplete="new-password" required><button>Change password</button></form></div>
<?php endif; ?>
</div></body></html>
