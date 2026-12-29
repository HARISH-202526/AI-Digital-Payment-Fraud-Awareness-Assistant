'use strict';

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

const RISK_RULES = [
  { id: 'secret', points: 5, label: 'Asks for an OTP, UPI PIN, CVV, or password.', test: /\b(otp|one[- ]time password|upi pin|atm pin|mpin|cvv|cvc|password|passcode)\b/i },
  { id: 'receive-pin', points: 5, label: 'Suggests entering a PIN or scanning a QR code to receive money.', test: /(receive|get|collect).{0,45}(money|payment|cash).{0,45}(pin|qr)|scan.{0,25}qr.{0,50}(receive|get|collect)|qr.{0,35}(receive|get money)/i },
  { id: 'remote', points: 4, label: 'Mentions screen sharing, remote access, or installing an unknown app.', test: /(anydesk|teamviewer|quick.?support|remote access|screen.?shar|install.{0,35}(apk|app)|download.{0,35}apk)/i },
  { id: 'link', points: 3, label: 'Contains a shortened or suspicious link.', test: /(bit\.ly|tinyurl|t\.co|cutt\.ly|rb\.gy|is\.gd|https?:\/\/[^\s]*(?:\.xyz|\.top|\.click|\.work|\.rest|\.zip)\b)/i },
  { id: 'kyc', points: 3, label: 'Uses KYC, account-blocking, or SIM-blocking pressure.', test: /(kyc|account|bank account|sim).{0,55}(block|suspend|expire|deactivat|freeze|update now)|update.{0,25}kyc/i },
  { id: 'urgency', points: 2, label: 'Creates urgency or threatens immediate action.', test: /(urgent|immediately|within (\d+|\w+) minutes|today only|last warning|will be blocked|account blocked|final notice|act now)/i },
  { id: 'prize', points: 3, label: 'Promises a prize, lottery, refund, or reward that may be fake.', test: /(lottery|won|winner|prize|cashback|reward|refund|gift voucher|free gift|claim.{0,20}(money|prize))/i },
  { id: 'fee', points: 3, label: 'Asks for an advance fee or payment to unlock money.', test: /(processing fee|registration fee|pay.{0,25}(first|advance|unlock)|deposit.{0,20}(job|salary|prize|loan)|fee.{0,25}(release|claim|receive))/i },
  { id: 'impersonation', points: 2, label: 'May be impersonating a bank, government office, or support team.', test: /(rbi|bank|police|customs|income tax|electricity board|courier|parcel|customer care|support team)/i },
  { id: 'investment', points: 3, label: 'Promises unusually high or guaranteed investment returns.', test: /(guaranteed return|double your money|daily profit|risk.?free profit|100% return|high return)/i }
];

const SAMPLES = {
  high: 'URGENT: Your bank account will be blocked today. Update KYC now at http://bit.ly/verify-bank. Share OTP and UPI PIN with our support agent to avoid suspension.',
  medium: 'Congratulations! You have won a free gift voucher and cashback reward. Claim your prize today. A processing fee may apply.',
  low: 'Your payment of Rs. 250 to ABC Stores was successful. Transaction reference: 123456789.'
};

const QUIZ_QUESTIONS = [
  {
    category: 'UPI SAFETY',
    question: 'A buyer says they will send you money. They ask you to scan a QR code and enter your UPI PIN to receive it. What should you do?',
    options: ['Scan it quickly to receive the money', 'Do not scan it or enter your PIN', 'Share your OTP with the buyer', 'Send a small amount first'],
    answer: 1,
    explanation: 'You do not need a UPI PIN to receive money. Entering the PIN authorises a payment from your account.'
  },
  {
    category: 'OTP PROTECTION',
    question: 'A caller says they are from your bank and needs your OTP to stop a suspicious transaction. What is safest?',
    options: ['Tell them the OTP', 'Share only the first four digits', 'End the call and contact your bank through its official channel', 'Send your card photo instead'],
    answer: 2,
    explanation: 'Never disclose an OTP to a caller. Contact your bank using its official app, website, or the number printed on your card.'
  },
  {
    category: 'PHISHING LINKS',
    question: 'You receive a message saying your bank account will be blocked unless you update KYC through a link. What should you do?',
    options: ['Open the link and update immediately', 'Forward it to friends', 'Ignore the link and verify through the official bank app or website', 'Reply with your account number'],
    answer: 2,
    explanation: 'Unexpected KYC links may be phishing. Open your bank app yourself or type the official website address.'
  },
  {
    category: 'REMOTE ACCESS',
    question: 'A person claiming to be customer support asks you to install a remote-access app to fix your UPI issue. What should you do?',
    options: ['Install it and follow instructions', 'Do not install it; contact the bank independently', 'Give them your phone unlock PIN', 'Keep the app open during payment'],
    answer: 1,
    explanation: 'Remote-access and screen-sharing apps can expose your device and payment activity.'
  },
  {
    category: 'REPORTING FRAUD',
    question: 'You notice an unauthorised money transfer from your bank account. What is the best immediate action?',
    options: ['Wait for 24 hours', 'Delete the SMS', 'Contact your bank and call 1930 promptly', 'Pay a recovery agent'],
    answer: 2,
    explanation: 'Act promptly. Contact your bank, call the national cyber fraud helpline 1930, and file a report at cybercrime.gov.in.'
  }
];

function escapeHtml(value) {
  return String(value).replace(/[&<>'"]/g, char => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    "'": '&#39;',
    '"': '&quot;'
  }[char]));
}

function scanMessage(message) {
  const input = String(message || '').trim();
  const matches = RISK_RULES.filter(rule => rule.test.test(input));
  let score = Math.min(100, matches.reduce((sum, item) => sum + item.points, 0) * 12);
  if (matches.some(item => item.id === 'secret' || item.id === 'receive-pin')) {
    score = Math.max(score, 80);
  }
  const level = score >= 60 ? 'HIGH' : score >= 25 ? 'MEDIUM' : 'LOW';
  const actions = level === 'HIGH'
    ? [
        'Do not click links, scan QR codes, or make a payment.',
        'Never share OTP, UPI PIN, CVV, or passwords.',
        'Contact your bank using the number on its official website or app.',
        'If money was lost, call 1930 immediately and report at cybercrime.gov.in.'
      ]
    : level === 'MEDIUM'
      ? [
          'Do not rush. Verify the sender using an independently found official contact.',
          'Do not open unknown links or install apps sent in messages.',
          'Never enter your UPI PIN to receive money.'
        ]
      : [
          'No obvious scam pattern was detected by the basic scanner.',
          'This does not prove the message is genuine. Verify the sender independently.',
          'Never share OTP, UPI PIN, CVV, or passwords.'
        ];

  return {
    score,
    level,
    title: level === 'HIGH' ? 'High risk — treat as suspicious' : level === 'MEDIUM' ? 'Caution — verify before acting' : 'Low indicators detected — stay alert',
    reasons: matches.length ? matches.map(item => item.label) : ['No configured scam pattern was found in this message.'],
    actions
  };
}

function renderScanResult(result) {
  $('#scanResult').innerHTML = `
    <div class="risk-top">
      <div>
        <span class="badge ${result.level}">${result.level} RISK</span>
        <h3>${escapeHtml(result.title)}</h3>
      </div>
      <div class="risk-score">${result.score}<small>/ 100</small></div>
    </div>
    <div class="result-block">
      <h4>Signals found</h4>
      <ul>${result.reasons.map(item => `<li>${escapeHtml(item)}</li>`).join('')}</ul>
    </div>
    <div class="result-block">
      <h4>Recommended next steps</h4>
      <ul>${result.actions.map(item => `<li>${escapeHtml(item)}</li>`).join('')}</ul>
    </div>
    <p class="disclaimer">Rule-based awareness check only, not a bank investigation or guarantee.</p>
  `;
}

$('#scanInput').addEventListener('input', event => {
  $('#scanCount').textContent = `${event.target.value.length.toLocaleString()} / 4,000`;
});

$$('[data-sample]').forEach(button => {
  button.addEventListener('click', () => {
    const text = SAMPLES[button.dataset.sample];
    $('#scanInput').value = text;
    $('#scanCount').textContent = `${text.length.toLocaleString()} / 4,000`;
    renderScanResult(scanMessage(text));
  });
});

$('#scanBtn').addEventListener('click', () => {
  const input = $('#scanInput').value.trim();
  if (!input) {
    $('#scanInput').focus();
    return;
  }
  renderScanResult(scanMessage(input));
});

function hasSensitivePattern(text) {
  return /\b(?:otp|pin|cvv|password)\b.*\d{3,8}|\b\d{4}[ -]?\d{4}[ -]?\d{4}\b/i.test(text);
}

function localAnswer(message) {
  const text = String(message || '').toLowerCase();
  if (/(otp|one.?time password|cvv|password|secret)/i.test(text)) {
    return 'Never share your OTP, CVV, password, or banking PIN with anyone. Banks and legitimate payment apps never ask you for these. Contact your bank only through its official app, card, or website.';
  }
  if (/(upi pin|qr code|scan.*qr|receive money)/i.test(text)) {
    return 'You do not need to enter your UPI PIN or scan a QR code to receive money. Entering a UPI PIN authorises a payment out of your account. Decline unexpected collect requests.';
  }
  if (/(1930|complaint|fraud|money.*lost|paid.*scam|transaction)/i.test(text)) {
    return 'Act quickly: call the national cyber fraud helpline 1930 and report at https://www.cybercrime.gov.in/. Contact your bank immediately through its official channel and save transaction IDs, screenshots, and messages.';
  }
  if (/(kyc|account.*block|bank.*call|customer care)/i.test(text)) {
    return 'Treat unexpected KYC or account-blocking messages cautiously. Do not click links or call numbers inside the message. Open your bank app yourself or type its official website address.';
  }
  if (/(job|work from home|investment|profit|loan|prize|lottery|reward)/i.test(text)) {
    return 'Be careful with offers promising guaranteed profit, easy jobs, prizes, or instant loans for an advance fee. Never transfer money just to unlock a promised reward or job.';
  }
  return 'I can help with UPI, QR codes, OTPs, KYC links, fake customer-care calls, and reporting cyber fraud in India. You can also paste a suspicious message into the Scam Scanner above.';
}

function addChatMessage(role, text, note = '') {
  const wrapper = document.createElement('div');
  wrapper.className = `msg ${role === 'user' ? 'msg-user' : 'msg-bot'}`;
  const bubble = document.createElement('div');
  bubble.className = 'msg-bubble';
  const body = document.createElement('p');
  body.style.margin = '0';
  body.textContent = text;
  bubble.appendChild(body);
  if (note) {
    const meta = document.createElement('div');
    meta.className = 'msg-note';
    meta.textContent = note;
    bubble.appendChild(meta);
  }
  wrapper.appendChild(bubble);
  $('#chatMessages').appendChild(wrapper);
  $('#chatMessages').scrollTop = $('#chatMessages').scrollHeight;
}

$('#chatForm').addEventListener('submit', event => {
  event.preventDefault();
  const input = $('#chatInput');
  const message = input.value.trim();
  if (!message) return;
  addChatMessage('user', message);
  input.value = '';
  const note = hasSensitivePattern(message)
    ? 'Tip: avoid typing real OTPs, PINs, or ID numbers.'
    : '';
  addChatMessage('bot', localAnswer(message), note);
});

$$('[data-question]').forEach(button => {
  button.addEventListener('click', () => {
    $('#chatInput').value = button.dataset.question;
    $('#chatForm').requestSubmit();
  });
});

$('#clearChat').addEventListener('click', () => {
  $('#chatMessages').innerHTML = `
    <div class="msg msg-bot">
      <div class="msg-bubble">
        <strong>Chat cleared.</strong>
        <p>Ask any digital payment safety question below.</p>
      </div>
    </div>
  `;
});

let quizIndex = 0;
let quizScore = 0;
let quizAnswered = false;

function startQuiz() {
  quizIndex = 0;
  quizScore = 0;
  quizAnswered = false;
  renderQuiz();
}

function renderQuiz() {
  const item = QUIZ_QUESTIONS[quizIndex];
  $('#quizArea').innerHTML = `
    <div class="quiz-top">
      <span>QUESTION ${quizIndex + 1} OF ${QUIZ_QUESTIONS.length}</span>
      <span>Score: ${quizScore} / ${QUIZ_QUESTIONS.length}</span>
    </div>
    <div class="quiz-progress"><div style="width:${(quizIndex / QUIZ_QUESTIONS.length) * 100}%"></div></div>
    <span class="eyebrow">${item.category}</span>
    <h3 class="quiz-question">${item.question}</h3>
    <div class="quiz-options">
      ${item.options.map((option, i) => `
        <button class="quiz-option" type="button" data-answer="${i}">
          <span class="option-letter">${String.fromCharCode(65 + i)}</span>
          <span>${option}</span>
        </button>
      `).join('')}
    </div>
    <div id="quizFeedback"></div>
    <div class="quiz-footer">
      <span>Choose the safest action.</span>
      <button class="btn btn-primary" id="quizNext" type="button" disabled>
        ${quizIndex === QUIZ_QUESTIONS.length - 1 ? 'See results' : 'Next question'}
      </button>
    </div>
  `;

  $$('[data-answer]', $('#quizArea')).forEach(button => {
    button.addEventListener('click', () => answerQuiz(Number(button.dataset.answer)));
  });

  $('#quizNext').addEventListener('click', () => {
    if (quizIndex === QUIZ_QUESTIONS.length - 1) showQuizResult();
    else {
      quizIndex += 1;
      quizAnswered = false;
      renderQuiz();
    }
  });
}

function answerQuiz(choice) {
  if (quizAnswered) return;
  quizAnswered = true;
  const item = QUIZ_QUESTIONS[quizIndex];
  const correct = choice === item.answer;
  if (correct) quizScore += 1;

  $$('[data-answer]', $('#quizArea')).forEach(button => {
    const value = Number(button.dataset.answer);
    button.disabled = true;
    if (value === item.answer) button.classList.add('correct');
    else if (value === choice) button.classList.add('wrong');
  });

  $('#quizFeedback').innerHTML = `
    <div class="quiz-explanation">
      <strong>${correct ? 'Correct!' : 'Not quite.'}</strong> ${item.explanation}
    </div>
  `;
  $('#quizNext').disabled = false;
  $('#quizArea .quiz-progress div').style.width = `${((quizIndex + 1) / QUIZ_QUESTIONS.length) * 100}%`;
}

function showQuizResult() {
  const percentage = Math.round((quizScore / QUIZ_QUESTIONS.length) * 100);
  const message = percentage === 100
    ? 'Excellent awareness!'
    : percentage >= 60
      ? 'Good work. Keep learning!'
      : 'Keep practising. You can improve!';

  $('#quizArea').innerHTML = `
    <div class="quiz-result">
      <span class="eyebrow">QUIZ COMPLETED</span>
      <h3>${message}</h3>
      <p>You answered ${quizScore} out of ${QUIZ_QUESTIONS.length} questions correctly (${percentage}%).</p>
      <button class="btn btn-primary" id="restartQuiz" type="button">Try again</button>
    </div>
  `;
  $('#restartQuiz').addEventListener('click', startQuiz);
}

startQuiz();
