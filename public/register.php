<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
secure_session_start();

$errors = [];
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_validate($_POST['csrf_token'] ?? null)) {
        http_response_code(403);
        exit('Invalid or missing CSRF token.');
    }

    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if (!preg_match('/^[A-Za-z0-9_]{3,50}$/', $username)) {
        $errors[] = 'Username must be 3–50 characters: letters, digits or underscore.';
    }
    if (strlen($password) < 8) {
        $errors[] = 'Password must be at least 8 characters.';
    }
    if (!$errors && user_find($username) !== null) {
        $errors[] = 'That username is already taken.';
    }

    if (!$errors) {
        if (user_create($username, $password)) {
            header('Location: login.php?registered=1', true, 302);
            exit;
        }
        $errors[] = 'Could not create the account.';
    }
    http_response_code(422);
}
$e = fn(string $s): string => htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
  <?php foreach ($errors as $err): ?><p style="color:#b00"><?= $e($err) ?></p><?php endforeach; ?>
  <form method="post" action="register.php">
    <?= csrf_field() ?>
    <label>Username <input name="username" value="<?= $e($username) ?>" required></label><br>
    <label>Password <input type="password" name="password" required minlength="8"></label><br>
    <button type="submit">Register</button>
  </form>
  <p><a href="login.php">Already registered? Log in</a></p>
</body></html>