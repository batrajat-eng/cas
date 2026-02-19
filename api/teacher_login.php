<?php
header("Content-Type: application/json");
header("Access-Control-Allow-Origin: *");

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

$db = require '../config/database.php';
$conn = new mysqli($db['host'], $db['user'], $db['pass'], $db['db']);

$email = $_POST['email'] ?? '';
$password = $_POST['password'] ?? '';

if ($email == '' || $password == '') {
    echo json_encode([
        "status" => "error",
        "message" => "Email and password required"
    ]);
    exit;
}

$stmt = $conn->prepare("
    SELECT id, name, college_id, password
    FROM users
    WHERE email = ?
      AND role = 'teacher'
    LIMIT 1
");

$stmt->bind_param("s", $email);
$stmt->execute();
$res = $stmt->get_result();

if ($res->num_rows === 1) {

    $user = $res->fetch_assoc();

    if (password_verify($password, $user['password'])) {

        // generate secure random token
        $token = bin2hex(random_bytes(32));

        $update = $conn->prepare("
            UPDATE users
            SET api_token = ?
            WHERE id = ?
        ");
        $update->bind_param("si", $token, $user['id']);
        $update->execute();

        echo json_encode([
            "status" => "success",
            "token" => $token,
            "uid" => $user['id'],
            "name" => $user['name'],
            "college_id" => $user['college_id']
        ]);
        exit;
    }
}

echo json_encode([
    "status" => "error",
    "message" => "Invalid credentials"
]);
