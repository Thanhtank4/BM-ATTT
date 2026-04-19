<?php
// layout.php - Header và Footer dùng chung cho tất cả trang
// Gọi: layout_header('Tiêu đề trang', 'tên-menu-active');
//       ... nội dung ...
//       layout_footer();

function layout_header(string $title, string $active = ''): void {
    $user = current_user();
    $nav = [
        'sqli'   => ['url' => 'sqli.php',   'label' => 'SQL Injection', 'icon' => '💉'],
        'xss'    => ['url' => 'xss.php',    'label' => 'XSS',           'icon' => '📜'],
        'brute'  => ['url' => 'brute.php',  'label' => 'Brute Force',   'icon' => '🔑'],
    ];
    ?>
<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= e($title) ?> — Lab Bảo Mật OWASP</title>
<style>
:root {
  --green: #2ea043; --green-bg: #2ea04318; --green-border: #2ea04355;
  --blue: #79c0ff; --surface: #161b22; --surface2: #21262d;
  --border: #30363d; --text: #c9d1d9; --muted: #8b949e;
  --bg: #0d1117; --red: #f85149; --red-bg: #da363318;
  --radius: 8px; --font: 'Segoe UI', system-ui, sans-serif;
  --mono: 'Cascadia Code', 'Courier New', monospace;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: var(--font); background: var(--bg); color: var(--text); min-height: 100vh; font-size: 14px; }

/* NAV */
nav { background: var(--surface); border-bottom: 1px solid var(--border); padding: 0 24px; display: flex; align-items: center; gap: 0; height: 52px; }
.nav-brand { font-weight: 700; font-size: 15px; color: var(--green); margin-right: 28px; text-decoration: none; display: flex; align-items: center; gap: 8px; }
.nav-links { display: flex; gap: 4px; flex: 1; }
.nav-link { padding: 6px 14px; border-radius: 6px; font-size: 13px; color: var(--muted); text-decoration: none; transition: all 0.15s; white-space: nowrap; }
.nav-link:hover { background: var(--surface2); color: var(--text); }
.nav-link.active { background: var(--green-bg); color: var(--green); border: 1px solid var(--green-border); }
.nav-right { margin-left: auto; display: flex; align-items: center; gap: 12px; font-size: 13px; color: var(--muted); }
.nav-user { color: var(--green); font-weight: 600; }
.nav-logout { color: var(--muted); text-decoration: none; padding: 5px 12px; border: 1px solid var(--border); border-radius: 6px; font-size: 12px; }
.nav-logout:hover { border-color: var(--red); color: var(--red); }

/* MAIN */
.main { max-width: 960px; margin: 28px auto; padding: 0 20px; }

/* PAGE HEADER */
.page-header { margin-bottom: 24px; }
.page-title { font-size: 20px; font-weight: 700; color: var(--text); margin-bottom: 6px; }
.page-sub { font-size: 13px; color: var(--muted); }

/* CARDS */
.card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 22px; margin-bottom: 20px; }
.card-title { font-size: 14px; font-weight: 600; color: var(--text); margin-bottom: 16px; padding-bottom: 12px; border-bottom: 1px solid var(--border); display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

/* OWASP BADGE */
.badge { font-size: 10px; font-weight: 600; padding: 2px 8px; border-radius: 20px; }
.badge-green { background: var(--green-bg); border: 1px solid var(--green-border); color: var(--green); }

/* OWASP INFO BOX */
.owasp-box { background: var(--green-bg); border-left: 3px solid var(--green); border-radius: 0 var(--radius) var(--radius) 0; padding: 12px 16px; margin: 12px 0; font-size: 12px; line-height: 1.9; }
.owasp-label { font-weight: 700; color: var(--green); font-family: var(--mono); }
.code-block { background: #010409; border: 1px solid var(--border); border-radius: 6px; padding: 12px 16px; font-family: var(--mono); font-size: 12px; color: var(--blue); line-height: 1.8; margin: 10px 0; overflow-x: auto; white-space: pre; }

/* FORM */
.form-group { margin-bottom: 14px; }
label { display: block; font-size: 12px; font-weight: 600; color: var(--muted); margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.5px; }
input[type=text], input[type=password], input[type=email], textarea, select {
  width: 100%; padding: 9px 12px; background: #010409; border: 1px solid var(--border);
  border-radius: 6px; color: var(--text); font-family: var(--font); font-size: 14px; transition: border 0.15s;
}
input:focus, textarea:focus { outline: none; border-color: var(--green); box-shadow: 0 0 0 3px var(--green-bg); }
textarea { resize: vertical; font-family: var(--font); }
.btn { display: inline-flex; align-items: center; gap: 6px; padding: 9px 20px; border-radius: 6px; font-size: 13px; font-weight: 600; cursor: pointer; border: none; font-family: var(--font); transition: all 0.15s; text-decoration: none; }
.btn-green { background: var(--green); color: #fff; }
.btn-green:hover { filter: brightness(1.15); }
.btn-sm { padding: 6px 14px; font-size: 12px; }

/* ALERTS */
.alert { padding: 10px 16px; border-radius: 6px; font-size: 13px; margin-bottom: 14px; display: flex; align-items: flex-start; gap: 8px; }
.alert-error   { background: var(--red-bg); border: 1px solid #da363355; color: var(--red); }
.alert-success { background: var(--green-bg); border: 1px solid var(--green-border); color: var(--green); }
.alert-info    { background: #1f6feb18; border: 1px solid #1f6feb55; color: #79c0ff; }

/* TABLE */
.table-wrap { overflow-x: auto; margin-top: 14px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th { background: var(--surface2); padding: 9px 14px; text-align: left; color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; font-weight: 600; }
td { padding: 9px 14px; border-bottom: 1px solid var(--border); vertical-align: top; }
tr:hover td { background: #ffffff08; }

/* COMMENT */
.comment-list { margin-top: 16px; }
.comment-item { padding: 12px 0; border-bottom: 1px solid var(--border); }
.comment-item:last-child { border-bottom: none; }
.comment-meta { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }
.comment-user { font-weight: 600; font-size: 13px; color: var(--green); }
.comment-time { font-size: 11px; color: var(--muted); }
.comment-body { font-size: 13px; line-height: 1.6; color: var(--text); }

/* DIVIDER */
hr { border: none; border-top: 1px solid var(--border); margin: 20px 0; }

/* HINT */
.hint { font-size: 12px; color: var(--muted); margin-top: 6px; }
.hint code { background: var(--surface2); padding: 1px 6px; border-radius: 4px; font-family: var(--mono); color: var(--blue); }

/* GRID */
.grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
@media (max-width: 640px) { .grid-2 { grid-template-columns: 1fr; } .nav-links { gap: 2px; } }
</style>
</head>
<body>
<nav>
  <a href="sqli.php" class="nav-brand">🔒 Lab OWASP</a>
  <div class="nav-links">
    <?php foreach ($nav as $key => $item): ?>
    <a href="<?= $item['url'] ?>" class="nav-link <?= $active===$key?'active':'' ?>">
      <?= $item['icon'] ?> <?= $item['label'] ?>
    </a>
    <?php endforeach; ?>
  </div>
  <div class="nav-right">
    <?php if (!empty($user['username'])): ?>
      <span>Xin chào, <span class="nav-user"><?= e($user['username']) ?></span></span>
      <a href="login.php?logout=1" class="nav-logout">Đăng xuất</a>
    <?php else: ?>
      <a href="login.php" class="nav-link">Đăng nhập</a>
    <?php endif; ?>
  </div>
</nav>
<div class="main">
    <?php
}

function layout_footer(): void {
    ?>
</div>
</body>
</html>
    <?php
}
?>