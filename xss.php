<?php
require_once 'config.php';
require_once 'layout.php';
require_login();

$user    = current_user();
$message = '';
$msg_type = 'success';

// ================================================================
// XỬ LÝ GỬI COMMENT
// ================================================================
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['submit_comment'])) {

    // [OWASP A01] Kiểm tra CSRF Token
    if (!verify_csrf($_POST['csrf_token'] ?? '')) {
        $message  = "Yêu cầu không hợp lệ (CSRF Token sai)!";
        $msg_type = 'error';
    } else {
        $content = trim($_POST['content'] ?? '');

        // [OWASP A04] Validate độ dài - tối đa 500 ký tự
        if (empty($content)) {
            $message  = "Nội dung bình luận không được để trống!";
            $msg_type = 'error';
        } elseif (strlen($content) > 500) {
            $message  = "Bình luận quá dài! Tối đa 500 ký tự.";
            $msg_type = 'error';
        } else {
            // [OWASP A03] Prepared Statement - ngăn SQL Injection khi lưu
            // Lưu nội dung gốc vào DB (KHÔNG encode khi lưu)
            // Chỉ encode khi HIỂN THỊ ra HTML
            $stmt = $pdo->prepare(
                "INSERT INTO comments (user_id, username, content) VALUES (?, ?, ?)"
            );
            $stmt->execute([$user['id'], $user['username'], $content]);
            $message  = "Đã gửi bình luận thành công!";
            $msg_type = 'success';
        }
    }
}

// Lấy danh sách comments
$comments = $pdo->query(
    "SELECT username, content, created_at FROM comments ORDER BY created_at DESC LIMIT 20"
)->fetchAll();

layout_header('XSS', 'xss');
?>

<div class="page-header">
  <div class="page-title">📜 Cross-Site Scripting (XSS) — Phòng thủ OWASP</div>
  <div class="page-sub">Trang bình luận được bảo vệ bằng Output Encoding và CSP Header</div>
</div>

<div class="grid-2">
  <!-- FORM BÌNH LUẬN -->
  <div class="card">
    <div class="card-title">
      Gửi bình luận
      <span class="badge badge-green">A03 — Output Encoding</span>
    </div>

    <?php if ($message): ?>
      <div class="alert alert-<?= $msg_type ?>"><?= e($message) ?></div>
    <?php endif; ?>

    <form method="POST">
      <!-- [OWASP A01] CSRF Token -->
      <input type="hidden" name="csrf_token" value="<?= e($_SESSION['csrf_token']) ?>">

      <div class="form-group">
        <label>Đang bình luận với tư cách</label>
        <!-- Username lấy từ session, không từ input người dùng -->
        <input type="text" value="<?= e($user['username']) ?>" disabled style="opacity:0.6">
      </div>

      <div class="form-group">
        <label>Nội dung bình luận <span style="color:var(--muted);font-weight:400">(tối đa 500 ký tự)</span></label>
        <textarea name="content" rows="4"
          placeholder="Thử nhập: <script>alert(document.cookie)</script> hoặc <img src=x onerror=alert(1)>"></textarea>
      </div>

      <button type="submit" name="submit_comment" class="btn btn-green">
        Gửi bình luận
      </button>
    </form>

    <div class="hint" style="margin-top:12px;">
      Thử các payload XSS:<br>
      <code>&lt;script&gt;alert(1)&lt;/script&gt;</code><br>
      <code>&lt;img src=x onerror=alert(document.cookie)&gt;</code><br>
      <code>&lt;svg/onload=alert(1)&gt;</code><br>
      → Tất cả sẽ hiển thị là text, không chạy được!
    </div>
  </div>

  <!-- GIẢI THÍCH BẢO MẬT -->
  <div class="card">
    <div class="card-title">Biện pháp phòng thủ XSS</div>

    <div class="owasp-box">
      <span class="owasp-label">[A03] Output Encoding</span><br>
      Dùng <code>htmlspecialchars()</code> khi xuất dữ liệu ra HTML — biến
      <code>&lt;script&gt;</code> thành <code>&amp;lt;script&amp;gt;</code> — vô hại!
    </div>

    <div class="code-block">// ✅ ĐÚNG — Encode khi xuất ra HTML
echo htmlspecialchars(
    $comment,
    ENT_QUOTES | ENT_HTML5,
    'UTF-8'
);
// Hoặc dùng hàm e() đã định nghĩa:
echo e($comment);

// ❌ SAI — Xuất thẳng không encode
// echo $comment;</div>

    <div class="owasp-box">
      <span class="owasp-label">[A05] Content Security Policy</span><br>
      Header CSP ngăn script từ nguồn ngoài thực thi:<br>
      <code>Content-Security-Policy: default-src 'self'</code>
    </div>

    <div class="owasp-box">
      <span class="owasp-label">[A02] HttpOnly Cookie</span><br>
      Cookie session có flag <code>HttpOnly=true</code> — JavaScript không thể đọc
      <code>document.cookie</code> để đánh cắp session
    </div>

    <div class="owasp-box">
      <span class="owasp-label">[A01] CSRF Token</span><br>
      Form bình luận yêu cầu CSRF Token hợp lệ — Ngăn kẻ tấn công tự động gửi comment giả
    </div>

    <div class="owasp-box">
      <span class="owasp-label">[A04] Input Validation</span><br>
      Username lấy từ <code>$_SESSION</code>, không từ form input — Kẻ tấn công không thể giả mạo tên người dùng
    </div>
  </div>
</div>

<!-- DANH SÁCH BÌNH LUẬN -->
<div class="card">
  <div class="card-title">
    Bình luận gần đây
    <span class="badge badge-green">Output được encode an toàn</span>
  </div>

  <?php if (empty($comments)): ?>
    <div class="alert alert-info">ℹ️ Chưa có bình luận nào. Hãy là người đầu tiên!</div>
  <?php else: ?>
    <div class="comment-list">
      <?php foreach ($comments as $c): ?>
      <div class="comment-item">
        <div class="comment-meta">
          <span class="comment-user"><?= e($c['username']) ?></span>
          <span class="comment-time"><?= e($c['created_at']) ?></span>
        </div>
        <div class="comment-body">
          <?php
          // [OWASP A03] Luôn dùng e() = htmlspecialchars() khi xuất ra HTML
          // Dù DB có lưu <script>alert(1)</script> cũng chỉ hiển thị là text
          echo e($c['content']);
          ?>
        </div>
      </div>
      <?php endforeach; ?>
    </div>
  <?php endif; ?>
</div>

<?php layout_footer(); ?>