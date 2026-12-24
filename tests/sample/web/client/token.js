// QPort Discovery 스모크 테스트용 예시 코드
const crypto = require("crypto");
const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
const token = jwt.sign(payload, privateKey, { algorithm: "RS256" });
