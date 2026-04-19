<?php
require_once 'config.php';

// Đăng xuất
if (isset($_GET['logout'])) {
    session_destroy();
    header("Location: login.php");
    exit;
}

// Đã đăng nhập rồi thì về trang chính
if (!empty($_SESSION['user_id'])) {
    header("Location: sqli.php");
    exit;
}

$error = '';

// ================================================================
// XỬ LÝ ĐĂNG NHẬP
// ================================================================
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['login'])) {

    // [OWASP A01] Kiểm tra CSRF Token
    if (!verify_csrf($_POST['csrf_token'] ?? '')) {
        $error = "Yêu cầu không hợp lệ (CSRF).";
    } else {
        $username = trim($_POST['username'] ?? '');
        $password = trim($_POST['password'] ?? '');

        // [OWASP A04] Input validation - whitelist ký tự
        if (!preg_match('/^[a-zA-Z0-9_]{3,30}$/', $username)) {
            $error = "Username không hợp lệ!";
        } elseif (empty($password)) {
            $error = "Vui lòng nhập mật khẩu!";
        } else {
            // [OWASP A03] Prepared Statement - không thể SQL Injection
            $stmt = $pdo->prepare("SELECT * FROM users WHERE username = ?");
            $stmt->execute([$username]);
            $user = $stmt->fetch();

            // [OWASP A07] Kiểm tra tài khoản có bị khóa không
            if ($user && $user['locked_until'] && new DateTime() < new DateTime($user['locked_until'])) {
                $error = "Tài khoản bị khóa! Vui lòng thử lại sau 15 phút.";

            } elseif ($user) {
                // Reset locked_until nếu đã hết hạn
                if ($user['locked_until']) {
                    $pdo->prepare("UPDATE users SET login_attempts=0, locked_until=NULL WHERE id=?")
                        ->execute([$user['id']]);
                    $user['login_attempts'] = 0;
                }

                // [OWASP A02] So sánh mật khẩu với bcrypt hash
                if (password_verify($password, $user['password'])) {
                    // Đăng nhập thành công
                    $pdo->prepare("UPDATE users SET login_attempts=0, locked_until=NULL WHERE id=?")
                        ->execute([$user['id']]);

                    // [OWASP A07] Regenerate session ID - ngăn Session Fixation
                    session_regenerate_id(true);
                    $_SESSION['user_id']  = $user['id'];
                    $_SESSION['username'] = $user['username'];
                    $_SESSION['role']     = $user['role'];
                    header("Location: sqli.php");
                    exit;

                } else {
                    // [OWASP A07] Tăng số lần sai, khóa sau 5 lần
                    $attempts = $user['login_attempts'] + 1;
                    if ($attempts >= 5) {
                        $lock = date('Y-m-d H:i:s', strtotime('+15 minutes'));
                        $pdo->prepare("UPDATE users SET login_attempts=?, locked_until=? WHERE id=?")
                            ->execute([$attempts, $lock, $user['id']]);
                        $error = "Sai mật khẩu quá 5 lần! Tài khoản bị khóa 15 phút.";
                    } else {
                        $pdo->prepare("UPDATE users SET login_attempts=? WHERE id=?")
                            ->execute([$attempts, $user['id']]);
                        // [OWASP A07] Thông báo lỗi chung - không tiết lộ username có tồn tại không
                        $error = "Sai tài khoản hoặc mật khẩu! (" . $attempts . "/5 lần)";
                    }
                }
            } else {
                // [OWASP A07] Cùng thông báo lỗi dù username không tồn tại
                $error = "Sai tài khoản hoặc mật khẩu!";
            }
        }
    }
}

require_once 'layout.php';
layout_header('Đăng nhập', '');
?>

<div class="page-header">
  <div class="page-title">🔑 Đăng nhập</div>
  <div class="page-sub">Trang đăng nhập được bảo vệ theo chuẩn OWASP Top 10</div>
</div>

<div class="grid-2">
  <!-- FORM ĐĂNG NHẬP -->
  <div class="card">
    <div class="card-title">
      Đăng nhập tài khoản
      <span class="badge badge-green">Secured</span>
    </div>

    <?php if ($error): ?>
      <div class="alert alert-error">⚠️ <?= e($error) ?></div>
    <?php endif; ?>

    <form method="POST">
      <!-- [OWASP A01] CSRF Token ẩn -->
      <input type="hidden" name="csrf_token" value="<?= e($_SESSION['csrf_token']) ?>">

      <div class="form-group">
        <label>Username</label>
        <input type="text" name="username" autocomplete="username" placeholder="Nhập username..." maxlength="30">
      </div>

      <div class="form-group">
        <label>Mật khẩu</label>
        <input type="password" name="password" autocomplete="current-password" placeholder="Nhập mật khẩu...">
      </div>

      <button type="submit" name="login" class="btn btn-green" style="width:100%">
        Đăng nhập
      </button>
    </form>

    <div class="hint" style="margin-top:14px;">
      Tài khoản: <code>admin/admin123</code> | <code>alice/password</code> | <code>bob/abc123</code>
    </div>
  </div>

  <!-- GIẢI THÍCH BẢO MẬT -->
  <div class="card">
    <div class="card-title">Biện pháp bảo mật OWASP</div>

    <div class="owasp-box">
      <span class="owasp-label">[A01] CSRF Token</span><br>
      Mỗi form có token ngẫu nhiên 32 bytes — Ngăn request giả mạo từ trang web khác
    </div>

    <div class="owasp-box">
      <span class="owasp-label">[A02] Bcrypt Hash (cost=12)</span><br>
      Mật khẩu không lưu dạng plaintext — Dù lộ DB cũng không crack được nhanh
    </div>

    <div class="owasp-box">
      <span class="owasp-label">[A03] Prepared Statement</span><br>
      Input không thể phá vỡ cấu trúc SQL — Thử <code>admin' OR '1'='1'--</code> sẽ thất bại
    </div>

    <div class="owasp-box">
      <span class="owasp-label">[A07] Rate Limiting</span><br>
      Sai 5 lần → khóa tài khoản 15 phút — Burp Intruder sẽ bị chặn hoàn toàn
    </div>

    <div class="owasp-box">
      <span class="owasp-label">[A07] Session Regeneration</span><br>
      Session ID mới sau đăng nhập — Ngăn Session Fixation Attack
    </div>

    <div class="code-block">$stmt = $pdo->prepare(
    "SELECT * FROM users WHERE username = ?"
);
$stmt->execute([$username]);
// Kiểm tra bcrypt
password_verify($password, $hash);</div>
  </div>
</div>

<?php layout_footer(); ?>
