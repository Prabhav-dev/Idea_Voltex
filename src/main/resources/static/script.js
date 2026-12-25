(() => {
    // 1. 3D Cryptographic Lattice Background Engine
    const canvas = document.getElementById('voltex-3d-canvas');
    if (canvas && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        const ctx = canvas.getContext('2d');
        let width = (canvas.width = window.innerWidth);
        let height = (canvas.height = window.innerHeight);
        let mouseX = 0;
        let mouseY = 0;

        window.addEventListener('resize', () => {
            width = canvas.width = window.innerWidth;
            height = canvas.height = window.innerHeight;
        });

        window.addEventListener('mousemove', (e) => {
            mouseX = (e.clientX / width - 0.5) * 0.6;
            mouseY = (e.clientY / height - 0.5) * 0.6;
        });

        // Generate 3D points on a rotating sphere/lattice
        const points = [];
        const count = 64;
        for (let i = 0; i < count; i++) {
            const phi = Math.acos(1 - (2 * (i + 0.5)) / count);
            const theta = Math.PI * (1 + Math.sqrt(5)) * i;
            const r = 240 + (i % 3) * 45;
            points.push({
                x: r * Math.sin(phi) * Math.cos(theta),
                y: r * Math.sin(phi) * Math.sin(theta),
                z: r * Math.cos(phi)
            });
        }

        let angleY = 0;
        let angleX = 0;

        function project(p) {
            const cosY = Math.cos(angleY);
            const sinY = Math.sin(angleY);
            const cosX = Math.cos(angleX);
            const sinX = Math.sin(angleX);

            const x1 = p.x * cosY - p.z * sinY;
            const z1 = p.z * cosY + p.x * sinY;
            const y2 = p.y * cosX - z1 * sinX;
            const z2 = z1 * cosX + p.y * sinX;

            const fov = 520;
            const scale = fov / (fov + z2 + 340);
            return {
                sx: width / 2 + x1 * scale,
                sy: height / 2 + y2 * scale,
                scale,
                z: z2
            };
        }

        function render() {
            ctx.clearRect(0, 0, width, height);
            angleY += 0.0022 + mouseX * 0.008;
            angleX += 0.0011 + mouseY * 0.008;

            const projected = points.map(project);

            // Draw lattice edges
            for (let i = 0; i < projected.length; i++) {
                for (let j = i + 1; j < projected.length; j++) {
                    const dx = projected[i].sx - projected[j].sx;
                    const dy = projected[i].sy - projected[j].sy;
                    const dist = Math.hypot(dx, dy);
                    if (dist < 135) {
                        const alpha = (1 - dist / 135) * 0.22;
                        ctx.strokeStyle = `rgba(56, 189, 248, ${alpha.toFixed(3)})`;
                        ctx.lineWidth = 1;
                        ctx.beginPath();
                        ctx.moveTo(projected[i].sx, projected[i].sy);
                        ctx.lineTo(projected[j].sx, projected[j].sy);
                        ctx.stroke();
                    }
                }
            }

            // Draw nodes
            for (const pt of projected) {
                const radius = Math.max(1.2, pt.scale * 3.1);
                const alpha = Math.min(0.9, Math.max(0.15, pt.scale * 0.85));
                ctx.fillStyle = `rgba(129, 140, 248, ${alpha.toFixed(3)})`;
                ctx.beginPath();
                ctx.arc(pt.sx, pt.sy, radius, 0, Math.PI * 2);
                ctx.fill();
            }

            requestAnimationFrame(render);
        }

        render();
    }

    // 2. 3D Perspective Card Tilt + Specular Highlight
    document.querySelectorAll('.card-3d').forEach((card) => {
        card.addEventListener('mousemove', (e) => {
            const rect = card.getBoundingClientRect();
            const x = e.clientX - rect.left;
            const y = e.clientY - rect.top;
            card.style.setProperty('--mouse-x', `${x}px`);
            card.style.setProperty('--mouse-y', `${y}px`);

            if (card.dataset.tilt !== 'off') {
                const rx = ((y / rect.height) - 0.5) * -5;
                const ry = ((x / rect.width) - 0.5) * 5;
                card.style.transform = `rotateX(${rx.toFixed(2)}deg) rotateY(${ry.toFixed(2)}deg)`;
            }
        });

        card.addEventListener('mouseleave', () => {
            card.style.transform = 'rotateX(0deg) rotateY(0deg)';
        });
    });

    // 3. Password Strength Meter on Signup
    const pwInput = document.getElementById('signup-password');
    const strengthFill = document.getElementById('strength-fill');
    const strengthText = document.getElementById('strength-text');
    if (pwInput && strengthFill && strengthText) {
        pwInput.addEventListener('input', () => {
            const val = pwInput.value;
            let score = 0;
            if (val.length >= 8) score++;
            if (/[A-Z]/.test(val)) score++;
            if (/[a-z]/.test(val)) score++;
            if (/[0-9]/.test(val)) score++;
            if (/[^A-Za-z0-9]/.test(val)) score++;

            const pct = (score / 5) * 100;
            strengthFill.style.width = `${pct}%`;
            if (score <= 2) {
                strengthFill.style.background = '#fb7185';
                strengthText.textContent = 'Weak — add uppercase, lowercase, digit & symbol (min 8 chars)';
            } else if (score <= 4) {
                strengthFill.style.background = '#fbbf24';
                strengthText.textContent = 'Moderate — almost meets all Sentinel policy rules';
            } else {
                strengthFill.style.background = '#34d399';
                strengthText.textContent = 'Strong — Argon2id policy satisfied';
            }
        });
    }

    // 4. Account Number Reveal Toggle on Dashboard
    const toggleAcctBtn = document.getElementById('toggle-acct-btn');
    const acctDisplay = document.getElementById('acct-display');
    if (toggleAcctBtn && acctDisplay) {
        let revealed = false;
        toggleAcctBtn.addEventListener('click', () => {
            revealed = !revealed;
            acctDisplay.textContent = revealed ? acctDisplay.dataset.full : acctDisplay.dataset.masked;
            toggleAcctBtn.textContent = revealed ? 'Hide' : 'Reveal';
        });
    }

    // 5. Secure CSRF-Protected Transfer Form Submission
    const transferForm = document.getElementById('transfer-form');
    const transferFeedback = document.getElementById('transfer-feedback');
    if (transferForm && transferFeedback) {
        transferForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            transferFeedback.innerHTML = '';

            const csrfToken = document.querySelector('meta[name="_csrf"]')?.content;
            const csrfHeader = document.querySelector('meta[name="_csrf_header"]')?.content || 'X-CSRF-TOKEN';

            const payload = {
                receiver: document.getElementById('tx-receiver').value.trim(),
                amount: parseFloat(document.getElementById('tx-amount').value),
                cipherSuite: document.getElementById('tx-cipher').value,
                note: document.getElementById('tx-note').value.trim()
            };

            try {
                const res = await fetch('/api/transactions/send', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        ...(csrfToken ? { [csrfHeader]: csrfToken } : {})
                    },
                    body: JSON.stringify(payload)
                });
                const data = await res.json();
                if (!res.ok) {
                    transferFeedback.innerHTML = `<div class="alert alert-error">${data.error || 'Transfer failed.'}</div>`;
                    return;
                }
                transferFeedback.innerHTML = `<div class="alert alert-success">Sent ₹${Number(data.amount).toFixed(2)} via ${data.cipherSuite}. Refreshing vault...</div>`;
                setTimeout(() => window.location.reload(), 700);
            } catch (err) {
                transferFeedback.innerHTML = `<div class="alert alert-error">Network error while submitting transfer.</div>`;
            }
        });
    }
})();
