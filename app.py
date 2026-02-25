from flask import Flask, request, jsonify, render_template_string
import whois
import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse

app = Flask(__name__)

HTML_PAGE = """
<!DOCTYPE html>
<html>
<head>
<title>PHISHING URL DETECTOR</title>
<link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@500&family=Inter:wght@400;600&display=swap" rel="stylesheet">

<style>
body{
    margin:0;
    font-family:'Inter',sans-serif;
    background:#050510;
    color:#fff;
    overflow-x:hidden;
}
body::before{
    content:"";
    position:fixed;
    width:200%;
    height:200%;
    background:radial-gradient(circle at 20% 20%,rgba(0,255,255,0.15),transparent 40%),
               radial-gradient(circle at 80% 80%,rgba(255,0,255,0.15),transparent 40%);
    animation:moveBg 15s linear infinite alternate;
    z-index:-1;
}
@keyframes moveBg{
    0%{transform:translate(0,0);}
    100%{transform:translate(-100px,-100px);}
}
.container{
    max-width:1200px;
    margin:auto;
    padding:60px 40px;
}
h1{
    text-align:center;
    font-family:'Orbitron',sans-serif;
    font-size:32px;
    letter-spacing:3px;
    margin-bottom:50px;
    color:#00ffff;
    text-shadow:0 0 20px #00ffff;
}
.input-section{
    text-align:center;
    margin-bottom:50px;
}
input{
    width:60%;
    padding:15px;
    border-radius:12px;
    border:1px solid #00ffff;
    background:#0d0d1f;
    color:#fff;
    outline:none;
}
input:focus{
    box-shadow:0 0 25px #00ffff;
}
button{
    padding:15px 25px;
    border-radius:12px;
    border:none;
    background:#00ffff;
    color:#000;
    font-weight:600;
    cursor:pointer;
    transition:.3s;
}
button:hover{
    background:#00e5ff;
    box-shadow:0 0 25px #00ffff;
}
.panel{
    display:flex;
    flex-wrap:wrap;
    gap:30px;
    justify-content:center;
}
.card{
    width:280px;
    padding:25px;
    border-radius:16px;
    background:rgba(255,255,255,0.05);
    backdrop-filter:blur(15px);
    border:1px solid rgba(255,255,255,0.1);
    transition:.4s;
}
.card:hover{
    transform:translateY(-10px) scale(1.03);
    box-shadow:0 0 30px rgba(0,255,255,0.6);
}
.card h3{
    font-size:13px;
    color:#aaa;
    margin:0;
}
.value{
    margin-top:10px;
    font-size:18px;
    font-weight:600;
}
.risk-meter{
    width:200px;
    height:200px;
    border-radius:50%;
    margin:40px auto;
    display:flex;
    align-items:center;
    justify-content:center;
    font-family:'Orbitron',sans-serif;
    font-size:20px;
    font-weight:600;
    color:#fff;
    transition:.5s;
}
.loading{
    text-align:center;
    margin-top:30px;
}
.loader{
    border:5px solid rgba(255,255,255,0.2);
    border-top:5px solid #00ffff;
    border-radius:50%;
    width:50px;
    height:50px;
    margin:auto;
    animation:spin 1s linear infinite;
}
@keyframes spin{
    0%{transform:rotate(0deg);}
    100%{transform:rotate(360deg);}
}
.footer{
    text-align:center;
    margin-top:80px;
    color:#888;
    font-size:14px;
}
.footer span{
    color:#00ffff;
}
</style>
</head>
<body>

<div class="container">

<h1>PHISHING URL DETECTOR</h1>

<div class="input-section">
<input type="text" id="url" placeholder="Enter domain (e.g., google.com)">
<button onclick="scan()">SCAN</button>
</div>

<div id="loading" class="loading" style="display:none;">
<div class="loader"></div>
</div>

<div id="riskMeter"></div>

<div class="panel" id="results"></div>

<div class="footer">
Created by <span>Rayan Hundekar | Aditi Kulkarni | Samarth Kolekar | Prasen Kakatkar </span>
</div>

</div>

<script>
document.getElementById("url").addEventListener("keydown",function(e){
    if(e.key==="Enter"){scan();}
});

async function scan(){

    document.getElementById("results").innerHTML="";
    document.getElementById("riskMeter").innerHTML="";
    document.getElementById("loading").style.display="block";

    let url=document.getElementById("url").value;

    let res=await fetch("/scan",{
        method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify({url:url})
    });

    let data=await res.json();
    document.getElementById("loading").style.display="none";

    let score = data.risk==="Low Risk" ? 20 :
                data.risk==="Medium Risk" ? 50 : 90;

    let hue = 120 - score;

    let meterHTML = `
        <div class="risk-meter" style="
        background:conic-gradient(hsl(${hue},100%,50%) ${score*3.6}deg,
                                   rgba(255,255,255,0.1) ${score*3.6}deg);
        box-shadow:0 0 40px hsl(${hue},100%,50%);
        ">
        ${data.risk}
        </div>
    `;
    document.getElementById("riskMeter").innerHTML = meterHTML;

    let html = `
        <div class="card"><h3>IP Address</h3><div class="value">${data.ip}</div></div>
        <div class="card"><h3>Domain Age (Days)</h3><div class="value">${data.age_days}</div></div>
        <div class="card"><h3>Creation Date</h3><div class="value">${data.creation_date}</div></div>
        <div class="card"><h3>SSL Valid</h3><div class="value">${data.ssl_valid}</div></div>
        <div class="card"><h3>SSL Expiry</h3><div class="value">${data.ssl_expiry}</div></div>
        <div class="card"><h3>HTTPS Enabled</h3><div class="value">${data.https}</div></div>
    `;
    document.getElementById("results").innerHTML = html;
}
</script>

</body>
</html>
"""

@app.route("/")
def home():
    return render_template_string(HTML_PAGE)

@app.route("/scan", methods=["POST"])
def scan():
    data = request.json
    raw_url = data.get("url")

    if not raw_url.startswith("http"):
        raw_url = "https://" + raw_url

    parsed = urlparse(raw_url)
    domain = parsed.hostname

    result = {
        "ip": "Unavailable",
        "creation_date": "Unknown",
        "age_days": "Unknown",
        "ssl_valid": False,
        "ssl_expiry": "Unknown",
        "https": parsed.scheme == "https",
        "risk": "Medium Risk"
    }

    risk_score = 0

    # DNS (critical)
    try:
        result["ip"] = socket.gethostbyname(domain)
    except:
        risk_score += 3

    # WHOIS
    try:
        domain_info = whois.whois(domain)
        creation_date = domain_info.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if creation_date and isinstance(creation_date, datetime):
            age_days = (datetime.now() - creation_date).days
            result["creation_date"] = str(creation_date)
            result["age_days"] = age_days
            if age_days < 180:
                risk_score += 3
    except:
        result["creation_date"] = "WHOIS lookup failed"

    # SSL
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain,443),timeout=5) as sock:
            with context.wrap_socket(sock,server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                result["ssl_valid"] = True
                result["ssl_expiry"] = cert.get("notAfter")
    except:
        result["ssl_valid"] = False
        risk_score += 2

    # HTTPS
    if not result["https"]:
        risk_score += 1

    # Final classification
    if risk_score == 0:
        result["risk"] = "Low Risk"
    elif risk_score <= 2:
        result["risk"] = "Medium Risk"
    else:
        result["risk"] = "High Risk"

    return jsonify(result)

if __name__ == "__main__":
    app.run(debug=True)