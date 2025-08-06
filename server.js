const express = require('express');
const crypto = require('crypto');
const app = express();
app.use(express.json({ limit: '20mb' }));

app.post('/decrypt', (req, res) => {
    try {
        const { encryptedDataBase64, mediaKeyBase64, mediaType } = req.body;

        const mediaKeyBuffer = Buffer.from(mediaKeyBase64, 'base64');
        const encryptedData = Buffer.from(encryptedDataBase64, 'base64');

        const infoMap = {
            image: 'WhatsApp Image Keys',
            sticker: 'WhatsApp Image Keys',
            video: 'WhatsApp Video Keys',
            audio: 'WhatsApp Audio Keys',
            document: 'WhatsApp Document Keys',
        };

        const info = infoMap[mediaType];
        if (!info) return res.status(400).send('Invalid media type');

        crypto.hkdf('sha256', mediaKeyBuffer, '', Buffer.from(info), 112, (err, key) => {
            if (err) return res.status(500).send(err.toString());

            const iv = key.slice(0, 16);
            const cipherKey = key.slice(16, 48);
            const ciphertext = encryptedData.slice(0, -10);

            const decipher = crypto.createDecipheriv('aes-256-cbc', cipherKey, iv);
            const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);

            res.send({ decryptedBase64: decrypted.toString('base64') });
        });
    } catch (e) {
        res.status(500).send(e.toString());
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Decryption service running on port ${PORT}`));
