<?php
require_once 'config.php';
require_once 'layout.php';
require_login();

$user = current_user();
$message  = '';
$msg_type = 'success';
$users_list = [];

// ================================================================
// XỬ LÝ ĐỔI MẬT KHẨU (Demo Rate Limiting)
// ================================================================
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['change_password'])) {

    // [OWASP A01] Kiểm tra CSRF
    if (!verify_csrf($_POST['csrf_token'] ?? '')) {
        $message  = "Yêu cầu không hợp lệ (CSRF Token sai)!";
        $msg_type = 'error';
    } else {
        $old_pass  = $_POST['old_password']  ?? '';
        $new_pass  = $_POST['new_password']  ?? '';
        $new_pass2 = $_POST['new_password2'] ?? '';

        // [OWASP A04] Validate mật khẩu mới
        if (empty($old_pass) || empty($new_pass)) {
            $message  = "Vui lòng điền đầy đủ thông tin!";
            $msg_type = 'error';
        } elseif ($new_pass !== $new_pass2) {
            $message  = "Mật khẩu mới không khớp!";
            $msg_type = 'error';
        } elseif (strlen($new_pass) < 8) {
            $message  = "Mật khẩu mới phải có ít nhất 8 ký tự!";
            $msg_type = 'error';
        } elseif (!preg_match('/[A-Z]/', $new_pass) || !preg_match('/[0-9]/', $new_pass)) {
            $message  = "Mật khẩu phải có ít nhất 1 chữ hoa và 1 số!";
            $msg_type = 'error';
        } else {
            // [OWASP A03] Prepared Statement lấy user
            $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
            $stmt->execute([$user['id']]);
            $u = $stmt->fetch();

            // [OWASP A02] Kiểm tra mật khẩu cũ bằng bcrypt
            if (!password_verify($old_pass, $u['password'])) {
                $message  = "Mật khẩu hiện tại không đúng!";
                $msg_type = 'error';
            } else {
                // [OWASP A02] Hash mật khẩu mới bằng bcrypt cost=12
                $new_hash = password_hash($new_pass, PASSWORD_BCRYPT, ['cost' => 12]);
                $pdo->prepare("UPDATE users SET password = ? WHERE id = ?")
                    ->execute([$new_hash, $user['id']]);
                $message  = "Đổi mật khẩu thành công!";
                $msg_type = 'success';
            }
        }
    }
}

// Lấy thông tin tất cả users (chỉ admin mới thấy)
if ($user['role'] === 'admin') {
    $users_list = $pdo->query(
        "SELECT id, username, email, role, login_attempts, locked_until, created_at FROM users ORDER BY id"
    )->fetchAll();
}

// Lấy thông tin user hiện tại
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
$stmt->execute([$user['id']]);
$current_user_data = $stmt->fetch();

layout_header('Brute Force', 'brute');
?>

<div class="page-header">
  <div class="page-title">🔑 Brute Force — Phòng thủ OWASP</div>
  <div class="page-sub">Cơ chế Rate Limiting, Bcrypt và chính sách mật khẩu mạnh</div>
</div>

<div class="grid-2">
  <!-- THÔNG TIN TÀI KHOẢN -->
  <div class="card">
    <div class="card-title">
      Thông tin tài khoản hiện tại
      <span class="badge badge-green">A07 — Rate Limiting</span>
    </div>

    <div class="table-wrap">
      <table>
        <tr><td style="color:var(--muted);width:160px">Username</td><td><strong><?= e($current_user_data['username']) ?></strong></td></tr>
        <tr><td style="color:var(--muted)">Email</td><td><?= e($current_user_data['email']) ?></td></tr>
        <tr><td style="color:var(--muted)">Vai trò</td><td><?= e($current_user_data['role']) ?></td></tr>
        <tr><td style="color:var(--muted)">Số lần sai</td>
          <td>
            <span style="color:<?= $current_user_data['login_attempts'] >= 3 ? 'var(--red)' : 'var(--green)' ?>">
              <?= $current_user_data['login_attempts'] ?>/5 lần
            </span>
          </td>
        </tr>
        <tr><td style="color:var(--muted)">Trạng thái</td>
          <td>
            <?php if ($current_user_data['locked_until'] && new DateTime() < new DateTime($current_user_data['locked_until'])): ?>
              <span style="color:var(--red)">🔒 Bị khóa đến <?= e($current_user_data['locked_until']) ?></span>
            <?php else: ?>
              <span style="color:var(--green)">✅ Hoạt động bình thường</span>
            <?php endif; ?>
          </td>
        </tr>
        <tr><td style="color:var(--muted)">Ngày tạo</td><td><?= e($current_user_data['created_at']) ?></td></tr>
      </table>
    </div>
  </div>

  <!-- ĐỔI MẬT KHẨU -->
  <div class="card">
    <div class="card-title">
      Đổi mật khẩu
      <span class="badge badge-green">A02 — Bcrypt</span>
    </div>

    <?php if ($message): ?>
      <div class="alert alert-<?= $msg_type ?>"><?= e($message) ?></div>
    <?php endif; ?>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= e($_SESSION['csrf_token']) ?>">

      <div class="form-group">
        <label>Mật khẩu hiện tại</label>
        <input type="password" name="old_password" placeholder="Nhập mật khẩu hiện tại">
      </div>

      <div class="form-group">
        <label>Mật khẩu mới</label>
        <input type="password" name="new_password" placeholder="Tối thiểu 8 ký tự, có chữ hoa và số">
      </div>

      <div class="form-group">
        <label>Xác nhận mật khẩu mới</label>
        <input type="password" name="new_password2" placeholder="Nhập lại mật khẩu mới">
      </div>

      <button type="submit" name="change_password" class="btn btn-green">Đổi mật khẩu</button>
    </form>

    <div class="hint" style="margin-top:10px;">
      Yêu cầu mật khẩu: ít nhất <code>8 ký tự</code>, có <code>1 chữ hoa</code> và <code>1 số</code>
    </div>
  </div>
</div>

<!-- GIẢI THÍCH BẢO MẬT -->
<div class="card">
  <div class="card-title">Biện pháp phòng thủ Brute Force</div>
  <div class="grid-2">
    <div>
      <div class="owasp-box">
        <span class="owasp-label">[A07] Rate Limiting — Account Lockout</span><br>
        Sau 5 lần đăng nhập sai → tài khoản bị khóa 15 phút. Burp Intruder dù thử hàng nghìn request cũng bị chặn hoàn toàn.
      </div>

      <div class="owasp-box">
        <span class="owasp-label">[A02] Bcrypt Hash (cost=12)</span><br>
        Mật khẩu được hash bằng bcrypt — thuật toán chậm cố ý. Dù lộ database, crack 1 mật khẩu mất hàng giờ đến hàng năm.
      </div>

      <div class="owasp-box">
        <span class="owasp-label">[A07] Generic Error Message</span><br>
        Cùng thông báo lỗi cho cả "sai username" và "sai password" — kẻ tấn công không biết username nào tồn tại.
      </div>
    </div>
    <div>
      <div class="owasp-box">
        <span class="owasp-label">[A07] Session Regeneration</span><br>
        Session ID mới sau mỗi lần đăng nhập thành công — ngăn Session Fixation và chiếm đoạt phiên.
      </div>

      <div class="owasp-box">
        <span class="owasp-label">[A04] Password Policy</span><br>
        Mật khẩu phải đủ độ phức tạp: 8+ ký tự, chữ hoa, số — tăng không gian tìm kiếm cho attacker.
      </div>

      <div class="owasp-box">
        <span class="owasp-label">[A02] HttpOnly Cookie</span><br>
        Session cookie có flag HttpOnly — XSS không thể đánh cắp cookie để bypass đăng nhập.
      </div>
    </div>
  </div>

  <div class="code-block">// Kiểm tra tài khoản bị khóa
if ($user['locked_until'] &&
    new DateTime() < new DateTime($user['locked_until'])) {
    die("Tài khoản bị khóa!");
}

// Tăng số lần sai, khóa sau 5 lần
$attempts = $user['login_attempts'] + 1;
if ($attempts >= 5) {
    $lock = date('Y-m-d H:i:s', strtotime('+15 minutes'));
    $pdo->prepare("UPDATE users SET login_attempts=?,
        locked_until=? WHERE id=?")
        ->execute([$attempts, $lock, $user['id']]);
}

// Hash mật khẩu mới bằng bcrypt cost=12
$hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);</div>
</div>

<!-- BẢNG QUẢN LÝ USER (chỉ admin) -->
<?php if ($user['role'] === 'admin' && !empty($users_list)): ?>
<div class="card">
  <div class="card-title">
    Quản lý tài khoản
    <span class="badge badge-green">Chỉ Admin</span>
  </div>
  <div class="table-wrap">
    <table>
      <tr>
        <th>ID</th><th>Username</th><th>Email</th><th>Role</th>
        <th>Lần sai</th><th>Khóa đến</th>
      </tr>
      <?php foreach ($users_list as $u): ?>
      <tr>
        <td><?= e($u['id']) ?></td>
        <td><?= e($u['username']) ?></td>
        <td><?= e($u['email']) ?></td>
        <td><?= e($u['role']) ?></td>
        <td>
          <span style="color:<?= $u['login_attempts'] >= 3 ? 'var(--red)' : 'var(--muted)' ?>">
            <?= e($u['login_attempts']) ?>/5
          </span>
        </td>
        <td style="font-size:12px;">
          <?php if ($u['locked_until']): ?>
            <span style="color:var(--red)"><?= e($u['locked_until']) ?></span>
          <?php else: ?>
            <span style="color:var(--muted)">—</span>
          <?php endif; ?>
        </td>
      </tr>
      <?php endforeach; ?>
    </table>
  </div>
</div>
<?php endif; ?>

<?php layout_footer(); ?>