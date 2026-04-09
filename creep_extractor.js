/**
 * FaRhash Attribute Extractor
 * Author: Shashank Tripathi
 * Description: Client-side script to harvest browser fingerprints 
 *              and hardware metrics for Zero-Trust identity.
 */
// Adapted from CreepJS (https://github.com/abrahamjuliot/creepjs)

// --- Canvas Fingerprinting ---
export function getCanvasFingerprint() {
    try {
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d');
        canvas.width = 200;
        canvas.height = 50;

        // Text with different fonts/styles (CreepJS style)
        ctx.textBaseline = "top";
        ctx.font = "14px 'Arial'";
        ctx.textBaseline = "alphabetic";
        ctx.fillStyle = "#f60";
        ctx.fillRect(125, 1, 62, 20);
        ctx.fillStyle = "#069";
        ctx.fillText("CreepJS Clone", 2, 15);
        ctx.fillStyle = "rgba(102, 204, 0, 0.7)";
        ctx.fillText("CreepJS Clone", 4, 17);

        // Add some complex drawing (bezier curves, etc.)
        ctx.beginPath();
        ctx.moveTo(20, 20);
        ctx.bezierCurveTo(20, 100, 200, 100, 200, 20);
        ctx.stroke();

        // Winding Rule test
        ctx.beginPath();
        ctx.arc(50, 50, 50, 0, Math.PI * 2, true);
        ctx.arc(50, 50, 25, 0, Math.PI * 2, true);
        ctx.fillStyle = "rgb(255, 0, 255)";
        ctx.fill("evenodd");

        return canvas.toDataURL();
    } catch (e) {
        return "Canvas Error: " + e.message;
    }
}

// --- Audio Fingerprinting ---
export async function getAudioFingerprint() {
    try {
        // Use OfflineAudioContext to render audio without playing it
        const context = new (window.OfflineAudioContext || window.webkitOfflineAudioContext)(1, 44100, 44100);

        // Create Oscillator
        const oscillator = context.createOscillator();
        oscillator.type = "triangle";
        oscillator.frequency.setValueAtTime(10000, context.currentTime);

        // Create Compressor (this is where hardware differences often show up)
        const compressor = context.createDynamicsCompressor();
        compressor.threshold.setValueAtTime(-50, context.currentTime);
        compressor.knee.setValueAtTime(40, context.currentTime);
        compressor.ratio.setValueAtTime(12, context.currentTime);
        // compressor.reduction is read-only in modern Web Audio API
        compressor.attack.setValueAtTime(0, context.currentTime);
        compressor.release.setValueAtTime(0.25, context.currentTime);

        oscillator.connect(compressor);
        compressor.connect(context.destination);
        oscillator.start(0);

        const renderedBuffer = await context.startRendering();
        const data = renderedBuffer.getChannelData(0);

        // Calculate a simple hash of the audio data
        let hash = 0;
        for (let i = 0; i < data.length; i++) {
            hash += Math.abs(data[i]);
        }
        return hash.toString();
    } catch (e) {
        return "Audio Error: " + e.message;
    }
}

// --- WebGL Fingerprinting ---
export function getWebGLFingerprint() {
    try {
        const canvas = document.createElement('canvas');
        const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
        if (!gl) return "WebGL Not Supported";

        const debugInfo = gl.getExtension('WEBGL_debug_renderer_info');
        if (!debugInfo) return "WebGL Debug Info Not Available";

        const vendor = gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL);
        const renderer = gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL);

        // Additional WebGL Params
        const aliasedLineWidthRange = gl.getParameter(gl.ALIASED_LINE_WIDTH_RANGE).toString();
        const aliasedPointSizeRange = gl.getParameter(gl.ALIASED_POINT_SIZE_RANGE).toString();
        const maxViewportDims = gl.getParameter(gl.MAX_VIEWPORT_DIMS).toString();

        return `${vendor} ~ ${renderer} [${aliasedLineWidthRange}, ${aliasedPointSizeRange}, ${maxViewportDims}]`;
    } catch (e) {
        return "WebGL Error: " + e.message;
    }
}

// --- Font Fingerprinting (Simplified) ---
export async function getFontFingerprint() {
    try {
        const baseFonts = ['monospace', 'sans-serif', 'serif'];
        const fontList = [
            'Arial', 'Helvetica', 'Times New Roman', 'Courier New', 'Verdana', 'Georgia', 'Palatino', 'Garamond', 'Bookman', 'Comic Sans MS', 'Trebuchet MS', 'Arial Black', 'Impact',
            'Segoe UI', 'Roboto', 'Ubuntu', 'Cantarell', 'Fira Sans', 'Droid Sans', 'DejaVu Sans', // Linux/Android
            'Cambria Math', 'Calibri', 'Consolas', // Windows
            'Menlo', 'Monaco', 'Helvetica Neue' // macOS
        ];

        const testString = "mmmmmmmmmmlli";
        const testSize = "72px";
        const h = document.getElementsByTagName("body")[0];

        const baseWidths = {};
        for (const baseFont of baseFonts) {
            const s = document.createElement("span");
            s.style.fontSize = testSize;
            s.style.fontFamily = baseFont;
            s.innerHTML = testString;
            h.appendChild(s);
            baseWidths[baseFont] = s.offsetWidth;
            h.removeChild(s);
        }

        const detectedFonts = [];
        for (const font of fontList) {
            let detected = false;
            for (const baseFont of baseFonts) {
                const s = document.createElement("span");
                s.style.fontSize = testSize;
                s.style.fontFamily = `'${font}', ${baseFont}`;
                s.innerHTML = testString;
                h.appendChild(s);
                const width = s.offsetWidth;
                h.removeChild(s);

                if (width !== baseWidths[baseFont]) {
                    detected = true;
                    break;
                }
            }
            if (detected) detectedFonts.push(font);
        }

        return detectedFonts.join(", ");
    } catch (e) {
        return "Font Error: " + e.message;
    }
}

// --- Navigator/Headless Fingerprinting ---
export function getNavigatorFingerprint() {
    try {
        const n = navigator;
        const data = {
            userAgent: n.userAgent,
            platform: n.platform,
            hardwareConcurrency: n.hardwareConcurrency,
            deviceMemory: n.deviceMemory,
            languages: (n.languages || []).join(', '),
            maxTouchPoints: n.maxTouchPoints,
            cookieEnabled: n.cookieEnabled,
            // Plugins loop
            plugins: n.plugins ? Array.from(n.plugins).map(p => p.name).join(',') : "No Plugins"
        };
        return JSON.stringify(data);
    } catch (e) {
        return "Navigator Error: " + e.message;
    }
}

// --- Screen Fingerprinting ---
export function getScreenFingerprint() {
    try {
        const s = screen;
        const data = {
            width: s.width,
            height: s.height,
            availWidth: s.availWidth,
            availHeight: s.availHeight,
            colorDepth: s.colorDepth,
            pixelDepth: s.pixelDepth,
            orientation: (screen.orientation || {}).type || "unknown",
            touchStart: ('ontouchstart' in window) // Touch Event Support
        };
        return JSON.stringify(data);
    } catch (e) {
        return "Screen Error: " + e.message;
    }
}

// --- Window/Viewport Fingerprinting ---
export function getWindowFingerprint() {
    try {
        return JSON.stringify({
            width: window.innerWidth,
            height: window.innerHeight,
            outerWidth: window.outerWidth,
            outerHeight: window.outerHeight
        });
    } catch (e) {
        return "Window Error: " + e.message;
    }
}

// --- Timezone & Intl Fingerprinting ---
export function getTimezoneFingerprint() {
    try {
        const d = new Date();
        const data = {
            timezoneOffset: d.getTimezoneOffset(),
            timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
            locale: Intl.DateTimeFormat().resolvedOptions().locale,
            calendar: Intl.DateTimeFormat().resolvedOptions().calendar,
            numberFormat: new Intl.NumberFormat().format(1234.56)
        };
        return JSON.stringify(data);
    } catch (e) {
        return "Timezone Error: " + e.message;
    }
}

// --- Math Fingerprinting ---
export function getMathFingerprint() {
    try {
        // Math functions can vary slightly across browsers/OS due to floating point implementation
        const data = {
            sin: Math.sin(1),
            cos: Math.cos(1),
            tan: Math.tan(1),
            pi: Math.PI,
            sqrt: Math.sqrt(2)
        };
        return JSON.stringify(data);
    } catch (e) {
        return "Math Error: " + e.message;
    }
}

// --- CSS Media Query Fingerprinting ---
export function getCSSMediaFingerprint() {
    try {
        const queries = [
            '(prefers-color-scheme: dark)',
            '(prefers-reduced-motion: reduce)',
            '(hover: hover)',
            '(pointer: fine)',
            '(color-gamut: p3)'
        ];
        // Return a compact string or hashable object
        const results = {};
        queries.forEach(q => {
            results[q] = window.matchMedia(q).matches;
        });
        return JSON.stringify(results);
    } catch (e) {
        return "CSS Media Error: " + e.message;
    }
}

// --- WebRTC IP Leak Detection ---
export function getWebRTCFingerprint() {
    return new Promise((resolve) => {
        try {
            const rtc = new RTCPeerConnection({ iceServers: [] });
            rtc.createDataChannel(''); // Enhance candidacy

            const candidates = new Set();

            rtc.onicecandidate = (e) => {
                if (e.candidate && e.candidate.candidate) {
                    const c = e.candidate.candidate;
                    // Extract IP (IPv4 or IPv6)
                    const ipMatch = c.match(/([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})|([a-f0-9]{1,4}(:[a-f0-9]{1,4}){7})/);
                    if (ipMatch) candidates.add(ipMatch[0]);
                }
            };

            // Create Offer
            rtc.createOffer().then(o => rtc.setLocalDescription(o));

            // Timeout after 1.5s (WebRTC is slow) - don't block forever
            setTimeout(() => {
                rtc.close();
                if (candidates.size === 0) resolve("WebRTC Disabled / mDNS Obfuscated");
                else resolve(Array.from(candidates).join(', '));
            }, 1000);

        } catch (e) {
            resolve("WebRTC Not Supported: " + e.message);
        }
    });
}

// --- Zoom / devicePixelRatio ---
export function getZoomFingerprint() {
    try {
        return `Ratio: ${window.devicePixelRatio.toFixed(2)}`;
    } catch (e) { return "Zoom Error"; }
}

// --- Privacy / Data ---
export function getDataFingerprint() {
    try {
        const dnt = navigator.doNotTrack || window.doNotTrack || navigator.msDoNotTrack;
        const cookies = navigator.cookieEnabled ? "Yes" : "No";
        const storage = (typeof localStorage !== 'undefined') ? "Yes" : "No";
        return `Cookies: ${cookies}, LS: ${storage}, DNT: ${dnt || 'Unspecified'}`;
    } catch (e) { return "Data Error"; }
}

// --- Audio Latency ---
export function getAudioLatencyFingerprint() {
    try {
        const ctx = new (window.AudioContext || window.webkitAudioContext)();
        const base = ctx.baseLatency || 0;
        const out = ctx.outputLatency || 0;
        const state = ctx.state;
        ctx.close();
        return `Base: ${base.toFixed(4)}s, Out: ${out.toFixed(4)}s (${state})`;
    } catch (e) { return "Audio Latency Error: " + e.message; }
}

// --- Battery Status (Async) ---
export async function getBatteryFingerprint() {
    try {
        if (navigator.getBattery) {
            const battery = await navigator.getBattery();
            const level = Math.round(battery.level * 100) + "%";
            const charging = battery.charging ? "Charging" : "Discharging";
            return `${level} ${charging}`;
        } else {
            return "Battery API Not Supported";
        }
    } catch (e) {
        return "Battery Access Denied: " + e.message;
    }
}

// --- 1. Video Codecs Support ---
export function getVideoFormats() {
    try {
        const v = document.createElement('video');
        const formats = {
            ogg: 'video/ogg; codecs="theora"',
            h264: 'video/mp4; codecs="avc1.42E01E"',
            webm: 'video/webm; codecs="vp8, vorbis"',
            vp9: 'video/webm; codecs="vp9"',
            hls: 'application/x-mpegURL'
        };
        const results = [];
        for (const [key, type] of Object.entries(formats)) {
            const can = v.canPlayType(type);
            if (can !== "") results.push(`${key}:${can}`);
        }
        return results.join(', ') || "No Video Support";
    } catch (e) { return "Video Error: " + e.message; }
}

// --- 2. Extended WebGL Parameters ---
export function getWebGLParams() {
    try {
        const canvas = document.createElement('canvas');
        const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
        if (!gl) return "N/A";

        const params = [
            gl.RED_BITS, gl.GREEN_BITS, gl.BLUE_BITS, gl.ALPHA_BITS,
            gl.DEPTH_BITS, gl.STENCIL_BITS,
            gl.MAX_TEXTURE_SIZE, gl.MAX_CUBE_MAP_TEXTURE_SIZE,
            gl.MAX_RENDERBUFFER_SIZE,
            gl.MAX_VERTEX_TEXTURE_IMAGE_UNITS, gl.MAX_TEXTURE_IMAGE_UNITS,
            gl.MAX_VARYING_VECTORS, gl.MAX_VERTEX_UNIFORM_VECTORS, gl.MAX_FRAGMENT_UNIFORM_VECTORS
        ];
        const values = params.map(p => gl.getParameter(p));
        return values.join(',');
    } catch (e) { return "WebGL Param Error"; }
}

// --- 3. Enhanced Touch Support ---
export function getTouchSupport() {
    try {
        const n = navigator;
        let touchEvent = 'ontouchstart' in window;
        let points = n.maxTouchPoints || 0;
        // Pointer events support
        let pointer = !!window.PointerEvent;
        return `Points: ${points}, Event: ${touchEvent}, Pointer: ${pointer}`;
    } catch (e) { return "Touch Error"; }
}

// --- 4. Network Info (IP Address) ---
export async function getIPAddress() {
    try {
        const res = await fetch('/api/my-ip');
        const data = await res.json();
        return data.ip || "Unknown";
    } catch (e) { return "IP Error"; }
}

// --- 5. Browser Details (Parsed) ---
export function getBrowserInfo() {
    try {
        // Use Client Hints if available
        if (navigator.userAgentData && navigator.userAgentData.brands) {
            return navigator.userAgentData.brands.map(b => `${b.brand} v${b.version}`).join(', ');
        }

        // Fallback Parsing
        const ua = navigator.userAgent;
        let browser = "Unknown";
        let version = "";

        if (ua.includes("Firefox")) {
            browser = "Firefox";
            version = (ua.match(/Firefox\/([0-9.]+)/) || [])[1];
        } else if (ua.includes("Chrome")) {
            browser = "Chrome";
            version = (ua.match(/Chrome\/([0-9.]+)/) || [])[1];
        } else if (ua.includes("Safari")) {
            browser = "Safari";
            version = (ua.match(/Version\/([0-9.]+)/) || [])[1];
        } else {
            return "Raw: " + ua.substring(0, 30) + "...";
        }

        return `${browser} ${version || 'Unknown'}`;
    } catch (e) { return "Browser Info Error"; }
}

// --- 6. HTTP Headers (Reflected) ---
export async function getHeadersFingerprint() {
    try {
        const res = await fetch('/api/client-headers');
        const data = await res.json();
        // Return sorted key-value pairs string
        // Use Newline for tooltip readability? No, 'join' with comma space is fine for value box that handles wrapping.
        // Actually, JSON.stringify might be clearer for structure.
        return JSON.stringify(data);
    } catch (e) { return "Header Error"; }
}

// Helper for hashing strings to 32-bit Integers
function simpleHash(str) {
    let hash = 0;
    if (str.length === 0) return hash;
    for (let i = 0; i < str.length; i++) {
        const char = str.charCodeAt(i);
        hash = (hash << 5) - hash + char;
        hash = hash & hash; // Convert to 32bit integer
    }
    return Math.abs(hash);
}

// --- 27. WebGL Extensions (Static) ---
export function getWebGLExtensions() {
    try {
        const c = document.createElement('canvas');
        const gl = c.getContext('webgl') || c.getContext('experimental-webgl');
        if (!gl) return 0;
        const exts = gl.getSupportedExtensions() || [];
        return simpleHash(exts.join(','));
    } catch (e) { return 0; }
}

// --- 28. Storage Quota (Static) ---
export async function getStorageQuota() {
    try {
        if (!navigator.storage || !navigator.storage.estimate) return "N/A";
        const est = await navigator.storage.estimate();
        return est.quota || 0;
    } catch (e) { return 0; }
}

// --- 29. Speech Voices (Dynamic) ---
export function getSpeechVoices() {
    return new Promise(resolve => {
        try {
            if (!window.speechSynthesis) return resolve(0);
            let voices = window.speechSynthesis.getVoices();
            if (voices.length > 0) {
                return resolve(simpleHash(voices.map(v => v.name).join(',')));
            }
            // Wait for event
            const onChange = () => {
                voices = window.speechSynthesis.getVoices();
                resolve(simpleHash(voices.map(v => v.name).join(',')));
                window.speechSynthesis.removeEventListener('voiceschanged', onChange);
            };
            window.speechSynthesis.addEventListener('voiceschanged', onChange);

            // Timeout Fallback (50ms - fast)
            setTimeout(() => {
                window.speechSynthesis.removeEventListener('voiceschanged', onChange);
                // Return what we have or 0
                voices = window.speechSynthesis.getVoices();
                resolve(voices.length > 0 ? simpleHash(voices.map(v => v.name).join(',')) : 0);
            }, 1500);
        } catch (e) { resolve(0); }
    });
}

// --- 30. Intl Fingerprint (Dynamic) ---
export function getIntlFingerprint() {
    try {
        // Date: Jan 30, 2020 04:05:06 UTC
        const date = new Date(Date.UTC(2020, 0, 30, 4, 5, 6));
        const options = {
            weekday: 'long', year: 'numeric', month: 'long', day: 'numeric',
            hour: 'numeric', minute: 'numeric', second: 'numeric',
            timeZoneName: 'long', hour12: true
        };
        const formatter = new Intl.DateTimeFormat('en-US', options);
        // Concatenate resolved options too for extra uniqueness
        const resolved = formatter.resolvedOptions();
        const str = formatter.format(date) + JSON.stringify(resolved);
        return simpleHash(str);
    } catch (e) { return 0; }
}
