<?php
session_start();

// CSRF token setup
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$dbFile = __DIR__ . '/data.sqlite';
$pdo = new PDO('sqlite:' . $dbFile);
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$pdo->exec('PRAGMA foreign_keys = ON');

// Create tables if they do not exist
$pdo->exec('CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)');

$pdo->exec('CREATE TABLE IF NOT EXISTS expenses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    expense_date TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT,
    amount REAL NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
)');

$errors = [];
$success = [];

function requireCsrf(): void
{
    global $errors;
    if (empty($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        $errors[] = 'セッションが期限切れか無効です。もう一度お試しください。';
        exit; // stop processing on CSRF failure
    }
}

function currentUser(): ?array
{
    if (!isset($_SESSION['user_id'])) {
        return null;
    }
    return [
        'id' => $_SESSION['user_id'],
        'username' => $_SESSION['username'],
    ];
}

// Authentication actions
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';

    if ($action === 'register') {
        requireCsrf();
        $username = trim($_POST['username'] ?? '');
        $password = $_POST['password'] ?? '';

        if ($username === '' || $password === '') {
            $errors[] = 'ユーザー名とパスワードは必須です。';
        } elseif (mb_strlen($username) > 50) {
            $errors[] = 'ユーザー名が長すぎます。';
        } elseif (strlen($password) < 8) {
            $errors[] = 'パスワードは8文字以上にしてください。';
        } else {
            try {
                $stmt = $pdo->prepare('INSERT INTO users (username, password_hash) VALUES (:username, :password_hash)');
                $stmt->execute([
                    ':username' => $username,
                    ':password_hash' => password_hash($password, PASSWORD_DEFAULT),
                ]);
                $success[] = 'アカウントを作成しました。ログインしてください。';
            } catch (PDOException $e) {
                if ($e->getCode() === '23000') {
                    $errors[] = 'そのユーザー名は既に使用されています。';
                } else {
                    $errors[] = '登録時にエラーが発生しました。';
                }
            }
        }
    }

    if ($action === 'login') {
        requireCsrf();
        $username = trim($_POST['username'] ?? '');
        $password = $_POST['password'] ?? '';

        $stmt = $pdo->prepare('SELECT id, password_hash FROM users WHERE username = :username');
        $stmt->execute([':username' => $username]);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);

        if ($user && password_verify($password, $user['password_hash'])) {
            $_SESSION['user_id'] = $user['id'];
            $_SESSION['username'] = $username;
            session_regenerate_id(true);
            $success[] = 'ログインしました。';
        } else {
            $errors[] = 'ユーザー名またはパスワードが違います。';
        }
    }

    if ($action === 'logout') {
        session_unset();
        session_destroy();
        header('Location: ' . $_SERVER['PHP_SELF']);
        exit;
    }

    // Expense actions require authentication
    if (currentUser()) {
        if ($action === 'add_or_update') {
            requireCsrf();
            $expenseId = $_POST['expense_id'] ?? '';
            $expenseDate = $_POST['expense_date'] ?? '';
            $category = trim($_POST['category'] ?? '');
            $description = trim($_POST['description'] ?? '');
            $amount = $_POST['amount'] ?? '';

            if ($expenseDate === '' || $category === '' || $amount === '') {
                $errors[] = '日付、カテゴリ、金額は必須です。';
            } elseif (!is_numeric($amount)) {
                $errors[] = '金額は数値で入力してください。';
            } else {
                $data = [
                    ':user_id' => currentUser()['id'],
                    ':expense_date' => $expenseDate,
                    ':category' => $category,
                    ':description' => $description,
                    ':amount' => (float) $amount,
                ];

                if ($expenseId) {
                    $data[':id'] = (int) $expenseId;
                    $stmt = $pdo->prepare('UPDATE expenses SET expense_date = :expense_date, category = :category, description = :description, amount = :amount, updated_at = CURRENT_TIMESTAMP WHERE id = :id AND user_id = :user_id');
                    $stmt->execute($data);
                    $success[] = '支出を更新しました。';
                } else {
                    $stmt = $pdo->prepare('INSERT INTO expenses (user_id, expense_date, category, description, amount) VALUES (:user_id, :expense_date, :category, :description, :amount)');
                    $stmt->execute($data);
                    $success[] = '支出を追加しました。';
                }
            }
        }

        if ($action === 'delete') {
            requireCsrf();
            $expenseId = (int)($_POST['expense_id'] ?? 0);
            $stmt = $pdo->prepare('DELETE FROM expenses WHERE id = :id AND user_id = :user_id');
            $stmt->execute([
                ':id' => $expenseId,
                ':user_id' => currentUser()['id'],
            ]);
            $success[] = '支出を削除しました。';
        }
    }
}

$currentUser = currentUser();
$expenses = [];
$totalAmount = 0;

if ($currentUser) {
    $stmt = $pdo->prepare('SELECT * FROM expenses WHERE user_id = :user_id ORDER BY expense_date DESC, created_at DESC');
    $stmt->execute([':user_id' => $currentUser['id']]);
    $expenses = $stmt->fetchAll(PDO::FETCH_ASSOC);
    foreach ($expenses as $expense) {
        $totalAmount += (float) $expense['amount'];
    }
}
?>
<!DOCTYPE html>
<html lang="ja">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ふたりの家計簿</title>
    <link rel="stylesheet" href="style.css">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Noto+Sans+JP:wght@400;600;700&display=swap" rel="stylesheet">
</head>
<body>
    <div class="page">
        <header class="site-header">
            <div class="logo">ふたりの家計簿</div>
            <?php if ($currentUser): ?>
                <div class="user-actions">
                    <span class="pill">ログイン中: <?php echo htmlspecialchars($currentUser['username'], ENT_QUOTES, 'UTF-8'); ?></span>
                    <form method="post" class="inline-form">
                        <input type="hidden" name="action" value="logout">
                        <button type="submit" class="ghost-btn">ログアウト</button>
                    </form>
                </div>
            <?php endif; ?>
        </header>

        <main>
            <div class="grid">
                <section class="card">
                    <div class="card-header">
                        <h1>ようこそ</h1>
                        <p>シンプルで安全な共有家計簿。夫婦2人だけのスペースです。</p>
                    </div>

                    <?php if (!$currentUser): ?>
                        <div class="auth-forms">
                            <div class="tab">
                                <input type="radio" id="tab-login" name="auth" checked>
                                <label for="tab-login">ログイン</label>
                                <div class="tab-content">
                                    <form method="post" class="form">
                                        <input type="hidden" name="action" value="login">
                                        <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
                                        <label>ユーザー名</label>
                                        <input type="text" name="username" required placeholder="user">
                                        <label>パスワード</label>
                                        <input type="password" name="password" required placeholder="********">
                                        <button type="submit">ログイン</button>
                                    </form>
                                </div>
                            </div>
                            <div class="tab">
                                <input type="radio" id="tab-register" name="auth">
                                <label for="tab-register">新規登録</label>
                                <div class="tab-content">
                                    <form method="post" class="form">
                                        <input type="hidden" name="action" value="register">
                                        <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
                                        <label>ユーザー名</label>
                                        <input type="text" name="username" required maxlength="50" placeholder="user">
                                        <label>パスワード</label>
                                        <input type="password" name="password" required minlength="8" placeholder="8文字以上">
                                        <button type="submit">アカウントを作成</button>
                                    </form>
                                </div>
                            </div>
                        </div>
                    <?php else: ?>
                        <div class="stats">
                            <div class="stat">
                                <div class="stat-label">登録済み支出</div>
                                <div class="stat-value"><?php echo number_format(count($expenses)); ?> 件</div>
                            </div>
                            <div class="stat">
                                <div class="stat-label">合計</div>
                                <div class="stat-value">¥<?php echo number_format($totalAmount); ?></div>
                            </div>
                        </div>
                        <form method="post" class="form shadow" id="expense-form">
                            <div class="form-header">
                                <div>
                                    <p class="eyebrow">入力/編集</p>
                                    <h2 id="form-title">支出を追加</h2>
                                </div>
                                <button type="button" class="ghost-btn" id="reset-form">リセット</button>
                            </div>
                            <input type="hidden" name="action" value="add_or_update">
                            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
                            <input type="hidden" name="expense_id" id="expense_id">

                            <div class="form-grid">
                                <label>
                                    日付
                                    <input type="date" name="expense_date" id="expense_date" required value="<?php echo date('Y-m-d'); ?>">
                                </label>
                                <label>
                                    カテゴリ
                                    <select name="category" id="category" required>
                                        <option value="">選択してください</option>
                                        <option value="食費">食費</option>
                                        <option value="日用品">日用品</option>
                                        <option value="交通">交通</option>
                                        <option value="住居">住居</option>
                                        <option value="エンタメ">エンタメ</option>
                                        <option value="その他">その他</option>
                                    </select>
                                </label>
                                <label>
                                    金額（円）
                                    <input type="number" name="amount" id="amount" required min="0" step="1" placeholder="5000">
                                </label>
                                <label>
                                    メモ
                                    <input type="text" name="description" id="description" placeholder="スーパーでまとめ買い">    
                                </label>
                            </div>
                            <div class="actions">
                                <button type="submit" class="primary-btn">保存する</button>
                            </div>
                        </form>
                    <?php endif; ?>

                    <?php if ($errors): ?>
                        <div class="alert error">
                            <?php foreach ($errors as $error): ?>
                                <p><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></p>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>

                    <?php if ($success): ?>
                        <div class="alert success">
                            <?php foreach ($success as $message): ?>
                                <p><?php echo htmlspecialchars($message, ENT_QUOTES, 'UTF-8'); ?></p>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                </section>

                <?php if ($currentUser): ?>
                <section class="card">
                    <div class="card-header">
                        <div>
                            <p class="eyebrow">履歴</p>
                            <h2>これまでの支出</h2>
                        </div>
                        <div class="pill">CSVバックアップ: <a href="export.php" class="link">ダウンロード</a></div>
                    </div>
                    <?php if (empty($expenses)): ?>
                        <p class="muted">まだ記録がありません。最初の支出を追加しましょう。</p>
                    <?php else: ?>
                        <div class="table-wrapper">
                            <table>
                                <thead>
                                    <tr>
                                        <th>日付</th>
                                        <th>カテゴリ</th>
                                        <th>メモ</th>
                                        <th class="numeric">金額</th>
                                        <th>操作</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php foreach ($expenses as $expense): ?>
                                        <tr data-expense='<?php echo json_encode($expense, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP); ?>'>
                                            <td><?php echo htmlspecialchars($expense['expense_date'], ENT_QUOTES, 'UTF-8'); ?></td>
                                            <td><span class="pill pill-soft"><?php echo htmlspecialchars($expense['category'], ENT_QUOTES, 'UTF-8'); ?></span></td>
                                            <td><?php echo htmlspecialchars($expense['description'], ENT_QUOTES, 'UTF-8'); ?></td>
                                            <td class="numeric">¥<?php echo number_format($expense['amount']); ?></td>
                                            <td class="actions">
                                                <button type="button" class="ghost-btn edit-btn">編集</button>
                                                <form method="post" class="inline-form" onsubmit="return confirm('削除してよろしいですか？');">
                                                    <input type="hidden" name="action" value="delete">
                                                    <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
                                                    <input type="hidden" name="expense_id" value="<?php echo $expense['id']; ?>">
                                                    <button type="submit" class="danger-btn">削除</button>
                                                </form>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php endif; ?>
                </section>
                <?php endif; ?>
            </div>
        </main>
    </div>

    <script>
        const editButtons = document.querySelectorAll('.edit-btn');
        const formTitle = document.getElementById('form-title');
        const resetBtn = document.getElementById('reset-form');
        const expenseForm = document.getElementById('expense-form');
        const fieldMap = {
            expense_id: document.getElementById('expense_id'),
            expense_date: document.getElementById('expense_date'),
            category: document.getElementById('category'),
            amount: document.getElementById('amount'),
            description: document.getElementById('description')
        };

        function resetForm() {
            if (!expenseForm) return;
            formTitle.textContent = '支出を追加';
            fieldMap.expense_id.value = '';
            fieldMap.expense_date.value = new Date().toISOString().split('T')[0];
            fieldMap.category.value = '';
            fieldMap.amount.value = '';
            fieldMap.description.value = '';
        }

        if (resetBtn) {
            resetBtn.addEventListener('click', resetForm);
        }

        editButtons.forEach(btn => {
            btn.addEventListener('click', () => {
                const row = btn.closest('tr');
                const data = JSON.parse(row.dataset.expense);
                formTitle.textContent = '支出を編集';
                fieldMap.expense_id.value = data.id;
                fieldMap.expense_date.value = data.expense_date;
                fieldMap.category.value = data.category;
                fieldMap.amount.value = data.amount;
                fieldMap.description.value = data.description || '';
                window.scrollTo({ top: 0, behavior: 'smooth' });
            });
        });
    </script>
</body>
</html>
