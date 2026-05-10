// scanner_service.js

const express = require('express');
// [수정됨] 라이브러리를 불러오는 방식을 더 안정적인 형태로 변경
const SpamScanner = require('spamscanner');

const app = express();
const port = 3000;

// 파이썬 서버가 보내는 text/plain 타입의 요청을 받도록 설정
app.use(express.text({ type: 'text/plain', limit: '10mb' }));

// [수정됨] new 키워드로 SpamScanner 인스턴스를 생성합니다.
const scanner = new SpamScanner();
console.log('SpamScanner 서비스가 성공적으로 초기화되었습니다.');

app.get('/', (req, res) => {
    res.status(200).json({ status: 'SpamScanner service is running' });
});

app.post('/scan', async (req, res) => {
    const emlContent = req.body;

    if (!emlContent || typeof emlContent !== 'string' || emlContent.length === 0) {
        console.error('오류: EML 내용이 비어있습니다.');
        return res.status(400).json({ error: 'Request body must contain EML content as plain text.' });
    }

    console.log(`EML 분석 요청 수신 (크기: ${emlContent.length} bytes)`);

    try {
        // [수정됨] scanner.scan() 호출이 이제 정상적으로 작동해야 합니다.
        const result = await scanner.scan(emlContent);
        console.log(`분석 완료: is_spam=${result.is_spam}`);

        res.status(200).json(result);
    } catch (error) {
        console.error('SpamScanner 분석 중 오류 발생:', error);
        res.status(500).json({ 
            error: 'An error occurred during spam analysis.',
            details: error.message 
        });
    }
});

app.listen(port, () => {
    console.log(`SpamScanner 서비스가 http://localhost:${port} 에서 실행 중입니다.`);
});
