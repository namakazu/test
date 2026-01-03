<?php
session_start();

if (!isset($_SESSION['user_id'])) {
    header('Location: index.php');
    exit;
}

$dbFile = __DIR__ . '/data.sqlite';
$pdo = new PDO('sqlite:' . $dbFile);
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

$stmt = $pdo->prepare('SELECT expense_date, category, description, amount, created_at FROM expenses WHERE user_id = :user_id ORDER BY expense_date DESC');
$stmt->execute([':user_id' => $_SESSION['user_id']]);
$rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

header('Content-Type: text/csv; charset=utf-8');
header('Content-Disposition: attachment; filename="expenses.csv"');

$output = fopen('php://output', 'w');
fputcsv($output, ['日付', 'カテゴリ', 'メモ', '金額', '登録日時']);

foreach ($rows as $row) {
    fputcsv($output, [$row['expense_date'], $row['category'], $row['description'], $row['amount'], $row['created_at']]);
}

fclose($output);
exit;
