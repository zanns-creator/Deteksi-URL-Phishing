// --- 1. INITIAL SETUP (Three.js) ---
const container = document.getElementById('canvas-container');
const scene = new THREE.Scene();
scene.fog = new THREE.FogExp2(0x0a0b10, 0.1); 

const camera = new THREE.PerspectiveCamera(75, window.innerWidth / window.innerHeight, 0.1, 1000);
const renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true });
renderer.setSize(window.innerWidth, window.innerHeight);
renderer.setPixelRatio(window.devicePixelRatio);
container.appendChild(renderer.domElement);

// --- 2. 3D OBJECTS ---
const geometry = new THREE.IcosahedronGeometry(4, 1);
const material = new THREE.MeshPhongMaterial({ 
    color: 0x00f2ff, 
    wireframe: true, 
    transparent: true, 
    opacity: 0.4, 
    emissive: 0x0077ff,
    emissiveIntensity: 0.5 
});
const backgroundObj = new THREE.Mesh(geometry, material);
scene.add(backgroundObj);

const particlesCount = 1000;
const posArray = new Float32Array(particlesCount * 3);
for(let i=0; i<particlesCount*3; i++) posArray[i] = (Math.random()-0.5)*20;
const particlesGeo = new THREE.BufferGeometry();
particlesGeo.setAttribute('position', new THREE.BufferAttribute(posArray, 3));
const particlesMat = new THREE.PointsMaterial({ 
    size: 0.02, 
    color: 0x00f2ff, 
    transparent: true, 
    blending: THREE.AdditiveBlending 
});
const particlesMesh = new THREE.Points(particlesGeo, particlesMat);
scene.add(particlesMesh);

scene.add(new THREE.PointLight(0xffffff, 1, 100));
camera.position.z = 8;

// --- 3. MOUSE PARALLAX ---
const mouse = { x: 0, y: 0 };
window.addEventListener('mousemove', (e) => {
    mouse.x = (e.clientX / window.innerWidth) * 2 - 1;
    mouse.y = -(e.clientY / window.innerHeight) * 2 + 1;
});

// --- 4. CHARTS ---
let securityChart, featureChart;
function initCharts() {
    const ctx1 = document.getElementById('securityChart').getContext('2d');
    securityChart = new Chart(ctx1, {
        type: 'line',
        data: {
            labels: ['M', 'T', 'W', 'T', 'F', 'S', 'S'],
            datasets: [{ label: 'Threats', data: [0, 0, 0, 0, 0, 0, 0], borderColor: '#00f2ff', tension: 0.4, fill: true, backgroundColor: 'rgba(0, 242, 255, 0.1)' }]
        },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { display: false }, x: { ticks: { color: 'gray' } } } }
    });

    const ctx2 = document.getElementById('featureChart').getContext('2d');
    featureChart = new Chart(ctx2, {
        type: 'bar',
        data: {
            labels: ['URL Len', 'Dots', 'HTTPS', 'Special Char', 'IP'],
            datasets: [{ data: [90, 75, 95, 60, 45], backgroundColor: 'rgba(0, 242, 255, 0.5)', borderRadius: 5 }]
        },
        options: { indexAxis: 'y', responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { display: false }, y: { ticks: { color: 'white' } } } }
    });
}

// --- 5. DATA UPDATER (Real-time Dashboard) ---
async function updateDashboard() {
    try {
        const response = await fetch('/get_stats');
        const data = await response.json();
        
        // FIX: Gunakan || 0 untuk mencegah tulisan 'undefined'
        document.getElementById('totalScan').innerText = data.total_scan || 0;
        document.getElementById('totalPhishing').innerText = data.total_phishing || 0;

        // Update Tabel History
        const list = document.getElementById('historyList');
        if (data.history && data.history.length > 0) {
            list.innerHTML = data.history.map(item => `
                <div class="history-item">
                    <span>${item.url.substring(0, 40)}...</span>
                    <span class="${item.result.toLowerCase()}-text">${item.result}</span>
                </div>
            `).join('');
        } else {
            list.innerHTML = '<p style="opacity:0.5">Belum ada aktivitas.</p>';
        }
        
        // Update Grafik Tren
        if (securityChart) {
            securityChart.data.datasets[0].data = [0, 0, 0, data.total_phishing || 0, 0, 0, data.total_scan || 0];
            securityChart.update();
        }
    } catch (e) { 
        console.warn("Database sedang sinkronisasi..."); 
        // Fallback ke 0 jika server belum siap mengirim data
        document.getElementById('totalScan').innerText = "0";
        document.getElementById('totalPhishing').innerText = "0";
    }
}

// --- 6. CORE SCAN LOGIC ---
document.getElementById('scanBtn').addEventListener('click', async () => {
    const url = document.getElementById('urlInput').value;
    if(!url) return alert("Masukkan URL!");
    
    document.getElementById('resultBox').style.display = 'block';
    document.getElementById('statusText').innerText = "MENGANALISIS...";
    
    // Warna Loading (Kuning)
    gsap.to(backgroundObj.material.color, { duration: 0.5, r: 1, g: 1, b: 0 });
    gsap.to(particlesMat.color, { duration: 0.5, r: 1, g: 1, b: 0 });

    try {
        const res = await fetch('/predict', { 
            method: 'POST', 
            headers: {'Content-Type': 'application/json'}, 
            body: JSON.stringify({url}) 
        });
        const data = await res.json();
        
        document.getElementById('statusText').innerText = data.status;
        document.getElementById('statusText').className = data.status === "Phishing" ? "phishing-text" : "aman-text";
        document.getElementById('confidenceText').innerText = data.confidence;

        // Perubahan Warna 3D
        const color = data.status === "Phishing" ? {r:1, g:0, b:0} : {r:0, g:1, b:0};
        gsap.to(backgroundObj.material.color, { duration: 1, ...color });
        gsap.to(backgroundObj.material.emissive, { duration: 1, ...color });
        gsap.to(particlesMat.color, { duration: 1, ...color });

        // Update dashboard secara real-time
        updateDashboard();
    } catch (e) { 
        alert("Gagal koneksi ke server!"); 
        gsap.to(backgroundObj.material.color, { duration: 1, r: 0, g: 0.95, b: 1 });
    }
});

// --- 7. FUNGSI PRINT REPORT ---
window.printReport = function(theme) {
    if (theme === 'dark') {
        document.body.classList.add('print-dark-mode');
    } else {
        document.body.classList.remove('print-dark-mode');
    }
    
    setTimeout(() => {
        window.print();
        document.body.classList.remove('print-dark-mode');
    }, 300);
};

// --- 8. ANIMATION LOOP ---
function animate() {
    requestAnimationFrame(animate);
    backgroundObj.rotation.y += 0.001;
    particlesMesh.rotation.y += 0.0005;
    gsap.to(camera.position, { duration: 1.5, x: mouse.x * 2, y: mouse.y * 1.5, ease: "power2.out" });
    camera.lookAt(backgroundObj.position);
    renderer.render(scene, camera);
}

initCharts();
animate();
updateDashboard();

window.addEventListener('resize', () => { 
    camera.aspect = window.innerWidth / window.innerHeight; 
    camera.updateProjectionMatrix(); 
    renderer.setSize(window.innerWidth, window.innerHeight); 
});