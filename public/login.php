<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
secure_session_start();

$error = '';
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_validate($_POST['csrf_token'] ?? null)) {
        http_response_code(403);
        exit('Invalid or missing CSRF token.');
    }

    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');
    $user = $username !== '' ? user_find($username) : null;

    if ($user !== null && password_verify($password, $user['password_hash'])) {
        session_regenerate_id(true);
        $_SESSION['user_id']    = (int)$user['id'];
        $_SESSION['username']   = $user['username'];
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        header('Location: dashboard.php', true, 302);
        exit;
    }
    http_response_code(401);
    $error = 'Invalid username or password.';
}
$e = fn(string $s): string => htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
  <h1>Login</h1>
  <?php if (isset($_GET['registered'])): ?><p>Account created — please log in.</p><?php endif; ?>
  <?php if ($error !== ''): ?><p style="color:#b00"><?= $e($error) ?></p><?php endif; ?>
  <form method="post" action="login.php">
    <?= csrf_field() ?>
    <label>Username <input name="username" value="<?= $e($username) ?>" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Login</button>
  </form>
  <p><a href="register.php">Create an account</a></p>
</body></html>