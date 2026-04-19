<?php
// ============================================================
// CONFIG.PHP - Kết nối database và các hằng số dùng chung
// ============================================================

define('DB_HOST', 'localhost');
define('DB_USER', 'root');
define('DB_PASS', '');
define('DB_NAME', 'lab_secure');

// [OWASP A02] Kết nối PDO với charset utf8mb4
try {
    $pdo = new PDO(
        "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=utf8mb4",
        DB_USER,
        DB_PASS,
        [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false, // Dùng prepared statement thật
        ]
    );
} catch (PDOException $e) {
    // [OWASP A05] Không hiển thị lỗi chi tiết ra ngoài
    error_log("DB Connection failed: " . $e->getMessage());
    die("Không thể kết nối database. Vui lòng thử lại sau.");
}

// [OWASP A07] Cấu hình session bảo mật
session_start([
    'cookie_httponly' => true,      // JS không đọc được cookie
    'cookie_secure'   => false,     // Bật true nếu dùng HTTPS
    'cookie_samesite' => 'Strict',  // Chống CSRF qua cookie
    'use_strict_mode' => true,      // Chỉ chấp nhận session ID do server tạo
]);

// [OWASP A01] Tạo CSRF Token nếu chưa có
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// [OWASP A05] Security Headers
header("X-Frame-Options: DENY");
header("X-Content-Type-Options: nosniff");
header("X-XSS-Protection: 1; mode=block");
header("Referrer-Policy: strict-origin-when-cross-origin");
header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'");

// ==== HÀM DÙNG CHUNG ====

// [OWASP A01] Kiểm tra CSRF Token
function verify_csrf(string $token): bool {
    return isset($_SESSION['csrf_token'])
        && hash_equals($_SESSION['csrf_token'], $token);
}

// [OWASP A01] Kiểm tra đã đăng nhập chưa
function require_login(): void {
    if (empty($_SESSION['user_id'])) {
        header("Location: login.php");
        exit;
    }
}

// [OWASP A03] Output encoding - ngăn XSS
function e(string $str): string {
    return htmlspecialchars($str, ENT_QUOTES | ENT_HTML5, 'UTF-8');
}

// Lấy thông tin user hiện tại
function current_user(): array {
    return [
        'id'       => $_SESSION['user_id']   ?? 0,
        'username' => $_SESSION['username']  ?? '',
        'role'     => $_SESSION['role']      ?? '',
    ];
}
?>