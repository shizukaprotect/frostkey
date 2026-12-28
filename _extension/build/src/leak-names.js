// Names of what the leak finder finds. The extension uses them too.
/** The rules carry English names; the words that repeat are translated. */
const WORDS_TR = [
    [/^Secret-looking value$/, "Gizli olabilecek bir değer"], [/^High-entropy value assigned to a secret-looking name$/, "Gizli bir ada atanmış rastgele değer"], [/^Private key \(PEM\)$/, "Özel anahtar (PEM)"],
    [/^PuTTY private key file$/, "PuTTY özel anahtar dosyası"], [/^Password in a connection URL$/, "Bağlantı adresindeki parola"], [/^Password in a SQL statement$/, "SQL komutundaki parola"], [/^Password passed to curl -u$/, "curl komutundaki parola"],
    [/^HTTP Basic credentials.*/, "HTTP Basic kullanıcı adı ve parolası"], [/^Registry credentials in (an? )?(.+) file$/, "$2 dosyasındaki giriş bilgisi"],
    [/personal access token/i, "kişisel erişim jetonu"], [/access token/i, "erişim jetonu"], [/refresh token/i, "yenileme jetonu"], [/\btoken\b/i, "jetonu"], [/client secret/i, "istemci sırrı"], [/client ID/i, "istemci kimliği"], [/private key/i, "özel anahtarı"],
    [/secret key/i, "gizli anahtarı"], [/access key ID/i, "erişim anahtarı kimliği"], [/access key/i, "erişim anahtarı"], [/API key/i, "API anahtarı"], [/\bkey\b/i, "anahtarı"], [/\bpassword\b/i, "parolası"], [/\bsecret\b/i, "sırrı"], [/incoming webhook URL|webhook URL/i, "webhook adresi"],
];
export function named(about, language) {
    if (language !== "tr")
        return about;
    for (const [re, tr] of WORDS_TR)
        if (re.test(about))
            return about.replace(re, tr);
    return about;
}
