<?php
require_once 'config.php';
require_once 'layout.php';
require_login();

$results = [];
$searched = false;
$keyword = '';

// ================================================================
// XỬ LÝ TÌM KIẾM SẢN PHẨM
// ================================================================
if (isset($_GET['search'])) {
    $searched = true;
    $keyword  = trim($_GET['search'] ?? '');

    // [OWASP A04] Validate độ dài input
    if (strlen($keyword) > 100) {
        $keyword = substr($keyword, 0, 100);
    }

    // [OWASP A03] Prepared Statement - tuyệt đối không SQL Injection
    // Dùng LIKE với wildcard để tìm kiếm linh hoạt
    $stmt = $pdo->prepare(
        "SELECT id, name, category, price, description
         FROM products
         WHERE name LIKE ? OR category LIKE ?
         ORDER BY name ASC
         LIMIT 20"
    );
    $like = '%' . $keyword . '%';
    $stmt->execute([$like, $like]);
    $results = $stmt->fetchAll();
}

layout_header('SQL Injection', 'sqli');
?>

<div class="page-header">
  <div class="page-title">💉 SQL Injection — Phòng thủ OWASP</div>
  <div class="page-sub">Tìm kiếm sản phẩm được bảo vệ bằng Prepared Statement</div>
</div>

<div class="grid-2">
  <!-- FORM TÌM KIẾM -->
  <div class="card">
    <div class="card-title">
      Tìm kiếm sản phẩm
      <span class="badge badge-green">A03 — Prepared Statement</span>
    </div>

    <form method="GET">
      <div class="form-group">
        <label>Từ khóa tìm kiếm</label>
        <input type="text" name="search"
          value="<?= e($keyword) ?>"
          placeholder="Thử nhập SQL Injection: ' OR '1'='1"
          maxlength="100">
      </div>
      <button type="submit" class="btn btn-green">Tìm kiếm</button>
    </form>

    <div class="hint" style="margin-top:12px;">
      Thử payload: <code>' OR '1'='1</code> hoặc <code>' UNION SELECT 1,2,3,4,5--</code><br>
      → Prepared Statement sẽ tìm đúng chuỗi đó, không thể inject!
    </div>

    <?php if ($searched): ?>
    <hr>
    <?php if (!empty($results)): ?>
      <div class="alert alert-success">✅ Tìm thấy <?= count($results) ?> kết quả cho "<?= e($keyword) ?>"</div>
      <div class="table-wrap">
        <table>
          <tr>
            <th>ID</th><th>Tên sản phẩm</th><th>Danh mục</th><th>Giá (VNĐ)</th>
          </tr>
          <?php foreach ($results as $row): ?>
          <tr>
            <!-- [OWASP A03] Tất cả output đều qua e() = htmlspecialchars() -->
            <td><?= e($row['id']) ?></td>
            <td><?= e($row['name']) ?></td>
            <td><?= e($row['category']) ?></td>
            <td><?= number_format($row['price'], 0, ',', '.') ?> ₫</td>
          </tr>
          <?php endforeach; ?>
        </table>
      </div>
    <?php else: ?>
      <div class="alert alert-info">ℹ️ Không tìm thấy kết quả nào cho "<?= e($keyword) ?>"</div>
    <?php endif; ?>
    <?php endif; ?>
  </div>

  <!-- GIẢI THÍCH BẢO MẬT -->
  <div class="card">
    <div class="card-title">Biện pháp phòng thủ SQL Injection</div>

    <div class="owasp-box">
      <span class="owasp-label">[A03] Prepared Statement</span><br>
      Tách biệt hoàn toàn câu lệnh SQL và dữ liệu đầu vào. Dù nhập
      <code>' OR '1'='1</code> hay <code>UNION SELECT</code> cũng chỉ được xử lý như chuỗi ký tự thông thường.
    </div>

    <div class="code-block">// ✅ ĐÚNG — Prepared Statement
$stmt = $pdo->prepare(
    "SELECT * FROM products
     WHERE name LIKE ?"
);
$stmt->execute(['%' . $keyword . '%']);

// ❌ SAI — Ghép chuỗi (dễ bị tấn công)
// $sql = "SELECT * FROM products
//   WHERE name LIKE '%$keyword%'";</div>

    <div class="owasp-box">
      <span class="owasp-label">[A03] Output Encoding</span><br>
      Mọi dữ liệu từ DB khi xuất ra HTML đều qua <code>htmlspecialchars()</code> — ngăn Second-Order XSS
    </div>

    <div class="owasp-box">
      <span class="owasp-label">[A04] Input Validation</span><br>
      Giới hạn độ dài input tối đa 100 ký tự — tránh tấn công DoS qua query quá lớn
    </div>

    <div class="owasp-box">
      <span class="owasp-label">[A02] Cấu hình PDO</span><br>
      <code>ATTR_EMULATE_PREPARES = false</code> — Dùng prepared statement thật của MySQL, không giả lập
    </div>

    <div class="owasp-box">
      <span class="owasp-label">[A05] Không lộ lỗi DB</span><br>
      <code>ERRMODE_EXCEPTION</code> kết hợp <code>error_log()</code> — Lỗi ghi vào log, không hiển thị ra ngoài
    </div>
  </div>
</div>

<!-- BẢNG SẢN PHẨM MẶC ĐỊNH -->
<?php if (!$searched): ?>
<div class="card">
  <div class="card-title">Danh sách sản phẩm</div>
  <?php
  $all = $pdo->query("SELECT id, name, category, price FROM products ORDER BY category, name")->fetchAll();
  ?>
  <div class="table-wrap">
    <table>
      <tr><th>ID</th><th>Tên sản phẩm</th><th>Danh mục</th><th>Giá (VNĐ)</th></tr>
      <?php foreach ($all as $row): ?>
      <tr>
        <td><?= e($row['id']) ?></td>
        <td><?= e($row['name']) ?></td>
        <td><?= e($row['category']) ?></td>
        <td><?= number_format($row['price'], 0, ',', '.') ?> ₫</td>
      </tr>
      <?php endforeach; ?>
    </table>
  </div>
</div>
<?php endif; ?>

<?php layout_footer(); ?>