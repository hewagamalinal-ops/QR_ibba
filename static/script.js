// ---------------- Check URL safety ----------------
async function checkURL() {
    const url = document.getElementById('url-input').value;
    const resultEl = document.getElementById('result');
    resultEl.className = ""; // reset previous class
    resultEl.innerHTML = ""; // clear previous content

    if (!url) {
        alert("Please enter a URL");
        return;
    }

    try {
        const response = await fetch('/check', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ url: url })
        });
        const data = await response.json();

        // Display overall status
        resultEl.innerHTML = `<strong>Overall Status:</strong> ${data.overall_status}<br>`;

        // Add overall color
        if (data.overall_status.includes("✅")) resultEl.classList.add("safe");
        else if (data.overall_status.includes("⚠️")) resultEl.classList.add("danger");

        // Display individual API results
        if (data.checks) {
            for (let key in data.checks) {
                let msg = data.checks[key] || "Unknown";

                // Rename Google Safe Browsing to Google API Browsing
                let displayKey = key === "Google Safe Browsing" ? "Google API Browsing" : key;

                // Determine color
                let color = "orange"; // default
                const msgLower = msg.toLowerCase();
                if (msgLower.includes("safe")) color = "green";
                else if (msgLower.includes("threat") || msgLower.includes("malicious") || msgLower.includes("listed")) color = "red";

                // Convert any URL in the message into a clickable link
                const urlRegex = /(https?:\/\/[^\s]+)/g;
                const clickableMsg = msg.replace(urlRegex, '<a href="$1" target="_blank">$1</a>');

                resultEl.innerHTML += `<span style="color:${color}; font-weight:bold">${displayKey}: ${clickableMsg}</span><br>`;
            }
        }

    } catch (error) {
        console.error("Error checking URL:", error);
        resultEl.innerText = "Error checking URL.";
    }
}

// ---------------- Scan QR and check URL ----------------
async function scanQR() {
    const fileInput = document.getElementById('qr-file').files[0];
    const resultEl = document.getElementById('result');
    resultEl.className = ""; // reset previous class
    resultEl.innerHTML = "";

    if (!fileInput) {
        alert("Please upload a QR code image");
        return;
    }

    const formData = new FormData();
    formData.append("file", fileInput);

    try {
        const response = await fetch('/scan-qr', {
            method: 'POST',
            body: formData
        });
        const data = await response.json();

        // Fill input field if QR contains URL
        if (data.url) {
            document.getElementById('url-input').value = data.url;

            // Automatically check URL safety after scanning
            checkURL();
        }

        // Display overall status (if not URL)
        if (data.overall_status && !data.url) {
            resultEl.innerHTML = `<strong>Overall Status: ${data.overall_status}</strong>`;
            if (data.overall_status.includes("✅")) resultEl.classList.add("safe");
            else if (data.overall_status.includes("⚠️")) resultEl.classList.add("danger");
        } else if (data.status && !data.url) {
            resultEl.innerHTML = data.status;
            if (data.status.includes("✅")) resultEl.classList.add("safe");
            else if (data.status.includes("⚠️")) resultEl.classList.add("danger");
        }

        // Display individual API results
        if (data.checks) {
            for (let key in data.checks) {
                let msg = data.checks[key] || "Unknown";

                // Rename Google Safe Browsing to Google API Browsing
                let displayKey = key === "Google Safe Browsing" ? "Google API Browsing" : key;

                // Determine color
                let color = "orange";
                const msgLower = msg.toLowerCase();
                if (msgLower.includes("safe")) color = "green";
                else if (msgLower.includes("threat") || msgLower.includes("malicious") || msgLower.includes("listed")) color = "red";

                // Convert URLs into clickable links
                const urlRegex = /(https?:\/\/[^\s]+)/g;
                const clickableMsg = msg.replace(urlRegex, '<a href="$1" target="_blank">$1</a>');

                resultEl.innerHTML += `<span style="color:${color}; font-weight:bold">${displayKey}: ${clickableMsg}</span><br>`;
            }
        }

    } catch (error) {
        console.error("Error scanning QR code:", error);
        resultEl.innerText = "Error scanning QR code.";
    }
}
