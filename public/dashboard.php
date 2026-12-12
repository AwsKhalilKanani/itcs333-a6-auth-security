<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/csrf.php';
secure_session_start();

if (empty($_SESSION['user_id'])) {
    header('Location: login.php', true, 302);
    exit;
}
$name = htmlspecialchars((string)($_SESSION['username'] ?? ''), ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Dashboard</title></head>
<body>
  <h1>Dashboard</h1>
  <p>Welcome, <?= $name ?>.</p>
  <p><a href="logout.php">Logout</a></p>
</body></html>