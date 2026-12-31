# RemoteNovaDesk — Podsumowanie researchu i finalnej architektury (PL)

Ten dokument jest zwięzłym, kompletnym podsumowaniem po polsku wyników 5 niezależnych analiz technicznych (bezpieczeństwo/kryptografia, potok wideo/audio i presety, sieć P2P i tani VPS, klienci/input/sterowniki/podpisywanie oraz audyt licencji i clean-room). Stanowi punkt wyjścia dla **Fazy 1 (MVP)**.

---

## 1. Najważniejsze decyzje architektoniczne (uzgodnione i spójne)

| Obszar | Wybrane rozwiązanie | Dlaczego to wygrywa |
| :--- | :--- | :--- |
| **Licencja** | **Apache-2.0** (100% clean-room) | W pełni darmowa do modyfikacji i użytku komercyjnego + jawna klauzula patentowa (§3). Wyklucza GPL/AGPL (`RustDesk`, `Sunshine`, `Apollo`, `Aspia`, `usbipd-win`, GPL `FFmpeg`/`x264`/`x265`, `Slint`). |
| **Transport & WebRTC** | **`str0m` + `dimpl` (DTLS 1.2/1.3) + `aws-lc-rs`** (Rust, Sans-I/O) | Jedyny lekki, produkcyjnie dojrzały stos Rust na MIT/Apache-2.0 bez narzutu `libwebrtc` (30–70 MB i pułapki LGPL FFmpeg), z gotowym GCC/TWCC/REMB, `LeakyBucketPacer`, NACK/RTX, H.264/HEVC/AV1 i PR-SCTP. *(Unikamy przestarzałego `str0m-wincrypto` bez DTLS 1.3.)* |
| **Tożsamość i kryptografia** | **ECDSA P-256 (`secp256r1`)** wszędzie + efemeryczne **X25519 Noise** (`snow >= 0.10.2`) | Tylko P-256 ma sprzętowe wsparcie **jednocześnie** w Windows TPM 2.0 (CNG), Android StrongBox/TEE (API 28+), Web Crypto (`extractable: false`) oraz WebRTC `generateCertificate()`. Efemeryczne X25519 daje forward secrecy w tunelu Noise (pin `snow >= 0.10.2` omija lukę `RUSTSEC-2026-0626`). |
| **Model „Niezaufany tani VPS”** | **Noise tunel + podpisy P-256 SIGMA + pinning SHA-256 DTLS + HMAC potwierdzenie po DTLS** | Nawet przejęcie `root` na VPS-ie nie pozwala się zalogować, podmienić certyfikatu DTLS (MITM) ani podsłuchać obrazu/klawiatury. Samo SFrame zostało odrzucone, bo **nie szyfruje/nie uwierzytelnia kanału DataChannel (inputu)**. |
| **Serwer sygnalizacyjny** | **Rust (`axum 0.8` + `tokio` + `dashmap` + wbudowany STUN) + `caddy:2-alpine`** | Zero bazy, zero logów prywatnych IP/SDP, zero ruchu wideo przez serwer. Na VPS **1 vCPU / 1 GB RAM (~€4/mies.)** zużywa ok. **340–445 MB RAM przy 20 000 hostów online**. |
| **Host Windows (bezpieczeństwo)** | **Separacja 3 procesów** (`rnova-net` / `rnova-broker` / `rnova-desktop`) | Parser sieciowy/WebRTC siedzi w piaskownicy (`AppContainer`/Low IL); mały `SYSTEM` broker w Session 0 trzyma klucz TPM, weryfikuje certyfikaty/CRL, robi `SendSAS`, auto-lock i hash-chainowany log audytu (BLAKE3); worker desktopu działa z `uiAccess="true"` (izolowany shim pod `Winlogon`/UAC tylko z uprawnieniem `CAP_SECURE_DESKTOP`). |
| **Klienci** | **Wspólny rdzeń Rust (`rnova-core`) + natywne powłoki** (Win / Android / Web PWA) | Lepsze opóźnienia 120–144 Hz niż Flutter (+1–2 klatki kompozytora). Windows: D3D11 Flip Model `ALLOW_TEARING` + `egui` HUD (lub dashboard Tauri v2 + osobne natywne okno renderu). Android: Kotlin/Compose + `SurfaceView` + Async `MediaCodec` (`KEY_LOW_LATENCY=1`) + `jni` (MIT/Apache-2.0). Web: lekki TypeScript PWA (~150–400 KB). |
| **Przechwytywanie i enkodery** | **DXGI `DuplicateOutput1`** (+ fallback WGC) → shader HLSL D3D11 → **NVENC / AMF / oneVPL** | Zero-copy w VRAM. Używamy tylko MIT `nv-codec-headers` (`ffnvcodec`), MIT `AMF` i MIT `oneVPL` (dynamiczne ładowanie sterowników GPU; **nigdy** nie kopiujemy zamkniętych helperów NVIDIA SDK). |
| **Podpisywanie (koszt $0 na start)** | **SignPath.io Free OSS Plan** + **Microsoft Store MSIX** (Klient) | Oba są darmowe dla open-source Apache-2.0. Zero pakowaczy UPX, zero wrzucania własnych Root CA do systemu, zgłaszanie wydań do Microsoft Defender jako false-positive. |

---

## 2. Jak bezpiecznie przechowywać klucze na każdej platformie?

- **Windows Host (`SYSTEM`):** TPM 2.0 przez Windows CNG (`MS_PLATFORM_CRYPTO_PROVIDER`) z flagą **`NCRYPT_MACHINE_KEY_FLAG`** i ścisłym ACL (tylko `SYSTEM` + `Administrators`). Fallback dla starych PC bez TPM: `MS_KEY_STORAGE_PROVIDER` z jawnym ostrzeżeniem w UI.
- **Windows Klient (`CurrentUser`):** TPM 2.0 na koncie użytkownika, opcjonalnie chroniony przez Windows Hello (PIN/biometria).
- **Android:** **Android Keystore — StrongBox** (np. Titan M2) z automatycznym fallbackiem do **TEE** (`KeyInfo.getSecurityLevel()`) i opcją wymuszenia biometrii (`androidx.biometric`). Podpis 32-bajtowego skrótu wykonuje Kotlin — klucz prywatny **nigdy** nie opuszcza układu bezpiecznego.
- **Przeglądarka (Web PWA):**
  1. **Twarda zasada separacji pochodzenia:** klient webowy **nigdy nie może być hostowany na niezaufanym VPS-ie**! Hostujemy go jako niezależne, read-only statyczne pliki (np. GitHub Pages / Cloudflare Pages) z restrykcyjnym CSP, `Trusted Types` i `COOP/COEP`.
  2. Klucz urządzenia **ECDSA P-256 (`extractable: false`)** w **IndexedDB**, dodatkowo owinięty kluczem wyprowadzonym przez **WebAuthn PRF** (Passkey / YubiKey / Windows Hello z `userVerification: "required"`).
  3. **Klucz główny właściciela (Owner Root Key) NIGDY nie trafia do przeglądarki.** Przeglądarka dostaje wyłącznie certyfikat delegowany (`COSE_Sign1`) z krótkim TTL (1–24 h) i ograniczonymi uprawnieniami (np. bez `CAP_ADMIN` i bez `CAP_PAIR`).
  4. **Tryb „Obcy komputer” (Ephemeral Kiosk Mode):** klucz wyłącznie w RAM, jednorazowe parowanie QR `SPAKE2+`, kasowany przy zamknięciu karty.

---

## 3. Logowanie (Google / E-mail / SMS OTP), E2EE Vault i parowanie floty

Pełna specyfikacja: [architecture/auth-and-features.md](architecture/auth-and-features.md) · [ADR 0006](adr/0006-two-plane-account-auth-and-e2ee-key-vault.md).

1. **Rozdział dwóch płaszczyzn (Two-Plane Auth — zero utraty bezpieczeństwa!):**
   - **Płaszczyzna A (opcjonalna `AUTH_MODE=accounts`, wbudowany SQLite WAL na VPS +10–15 MB RAM):** logowanie przez **Google OIDC + PKCE** (wymiana kodu przez serwer, zero sekretów w binariach), **kod e-mail OTP** (`lettre` SMTP, `HMAC-SHA256`, TTL 10 min, max 3 próby) oraz opcjonalny **webhook SMS OTP** (wyłącznie płaszczyzna A z jawnym ostrzeżeniem o ryzyku SIM-swap!). Daje **tylko** listę zaszyfrowanych urządzeń i nieprzezroczysty blob **E2EE Key Vault**.
   - **Odszyfrowanie Vaultu po stronie klienta:** wymaga **Master Passphrase (`Argon2id` + `AES-256-GCM`)**, **WebAuthn PRF (Passkey/YubiKey)** albo zatwierdzenia **QR `SPAKE2+`** z już zaufanego urządzenia. Przeglądarka **nigdy** nie dostaje `SK_root`.
   - **Płaszczyzna B (dostęp do PC):** bez zmian — sprzętowy `ECDSA P-256` + certyfikaty `COSE_Sign1` + monotoniczne `CRL` + Noise/DTLS.
2. **Bootstrap (dodanie nowego PC):** Jednorazowy kod QR z protokołem **SPAKE2+ (RFC 9383)** nad niezaufanym VPS-em (dostępny również w trybie **`AUTH_MODE=none`**, bez kont i bez bazy!).
3. **Skala floty (Owner Root Key + `COSE_Sign1` + CRL):** Zamiast parować każdy telefon z każdym PC osobno ($O(N \times M)$), wszystkie Twoje PC znają Twój publiczny `PK_root`. Nowe urządzenie dostaje krótki certyfikat CBOR/`COSE_Sign1` podpisany przez `SK_root`.
4. **Ochrona przed cenzurą / rollbackiem CRL przez zhakowany VPS:** Host zapisuje `max_seen_crl_epoch` (odrzuca starsze listy), **każdy legalny klient „przypina” (staple) najnowszą `CRL_vN` w zaszyfrowanym handshaku Noise**, a krótkie TTL certyfikatów zamykają okno ataku nawet dla hosta całkowicie odciętego od aktualizacji.
5. **Dodatkowe funkcje wdrożone clean-room (bez telemetrii, reklam i GPL):**
   - **Wake-on-LAN (WOL)** przez inny działający PC w tym samym LAN (`CAP_POWER_WAKE`, MAC w zaszyfrowanych metadanych).
   - **Port Mapping (TCP/UDP nad WebRTC DataChannel)** (`CAP_PORT_MAP` + allowlista; umożliwia też czyste tunelowanie osobno zainstalowanego `usbipd-win` na `TCP:3240` bez pakowania kodu GPL!).
   - **Remote Assist** (jednorazowy kod/QR dla gościa, zgoda hosta `View Only` vs `Full Control`, pływający przycisk rozłączenia).
   - **Izolowany `rnova-probe.exe`** (wykrywa możliwości GPU bez wywalania hosta) + otwarty plik **`quirks.toml`**.
   - **Lokalny watchdog** w `rnova-broker.exe` (exponential backoff) + ręczny eksport zanonimizowanego ZIP-a diagnostycznego.
   - **Podpisany auto-updater** (`stable`/`beta`, SHA-256 + podpis oderwany + Authenticode) i ulepszony **Privacy Screen** (ukrywanie okienka **IME** i kursora fizycznego).

---

## 4. Presety (3 gamingowe + 2 biurowe) i strategia 4:4:4 / VFR

Szczegóły flag NVENC / AMF / oneVPL i negocjacji kodeków: [architecture/video-audio-presets.md](architecture/video-audio-presets.md).

| Preset | Rozdzielczość / FPS | Limit pasma | Kolor / Chroma | Kodeki (priorytet) | Audio Opus |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **G1 — Competitive** | 1080p @ 120–144 FPS (CFR) | 50 Mbps (target 30) | 4:2:0 8-bit | H.264 High > HEVC > AV1 | 10 ms `RESTRICTED_LOWDELAY`, 128 kbps + **Audio RED** |
| **G2 — Balanced** | 1440p @ 60–120 FPS (CFR) | 70 Mbps (target 40) | 4:2:0 8/10-bit | HEVC > AV1 > H.264 | 10 ms `RESTRICTED_LOWDELAY`, 160 kbps + **Audio RED** |
| **G3 — 4K HDR** | 2160p @ 60–120 FPS (CFR) | 80–120 Mbps | 4:2:0 10-bit BT.2020 PQ | HEVC Main 10 > AV1 Main 10 | 10 ms `RESTRICTED_LOWDELAY`, 192 kbps + **Audio RED** |
| **O1 — Biuro Żyleta** | Natywna @ **VFR 1–60 FPS** | 25 Mbps (idle <20 kbps) | **4:4:4** (3 poziomy!) | HEVC 4:4:4 > Split-Chroma > 10b 4:2:0 | 20 ms `AUDIO`, 64 kbps, LBRR FEC + **DTX** |
| **O2 — Biuro / LTE** | 1080p / 75% @ **VFR 1–30 FPS** | 6 Mbps (idle <10 kbps) | 4:2:0 8-bit | AV1 > HEVC > H.264 | 20 ms `AUDIO`, 32–48 kbps, LBRR FEC + **DTX** |

**3-poziomowa ostrość tekstu 4:4:4 (bez paywalla):**
1. **Tier 1:** Natywne sprzętowe **HEVC Main 4:4:4** (NVIDIA/Intel → Windows native / Chromium WebCodecs).
2. **Tier 2:** Uniwersalne **Split-Chroma 4:2:0 packing** (shader D3D11 pakuje pełne U/V w strumień 4:2:0 + shader WebGPU/HLSL/GLSL składa 4:4:4 po stronie klienta) — działa nawet na kartach AMD, Apple, Androidzie i we wszystkich przeglądarkach!
3. **Tier 3:** Fallback 10-bit 4:2:0 (`AV1 Main 10` / `HEVC Main 10`) z niskim `minQP`.

**Ważny detal audio (RFC 6716):** W trybie `OPUS_APPLICATION_RESTRICTED_LOWDELAY` (CELT) funkcja Opus In-Band FEC (`useinbandfec=1` / LBRR) jest **nieaktywna** — dlatego presety gamingowe używają **RFC 2198 Audio RED (`audio/red`)**, a biurowe używają `AUDIO` + `useinbandfec=1` + `usedtx=1`.

---

## 5. Przebijanie NAT i budżet VPS-a (~€4/mies.)

1. **Maksymalizacja P2P bez TURN (szacowane ~90–95% połączeń):**
   - **Dual-stack IPv6 ICE** (omija CGNAT na LTE/5G i światłowodach).
   - **Host-side `portmapper`** (`igd-next` + `crab_nat`: UPnP IGDv1/v2 + NAT-PMP + PCP) — otwarcie 1 portu UDP na domowym routerze pozwala klientowi za Symmetric NAT połączyć się bezpośrednio!
   - **Trickle ICE** + lokalne adresy LAN + `mdns-sd` (rozwiązywanie `.local` z przeglądarek).
   - **Dwa serwery STUN** (wbudowany na VPS + `stun.cloudflare.com:3478`) do natychmiastowej diagnozy Symmetric NAT.
   - **Awaryjny ICE-TCP** (z automatycznym limitem pasma 10–15 Mbps).
2. **Opcjonalny TURN (Etap 2 tylko przy błędzie P2P):** Domyślnie wyłączony (0 obciążenia VPS-a). Wsparcie dla własnego **BYO-TURN** (np. darmowe **1 TB/mies.** w Cloudflare Realtime TURN, albo własny `coturn` / `eturnal` z limitem `max-bps` i blokadą prywatnych IP przeciwko SSRF).

---

## 6. Status wdrożenia `v0.1.0`, Clean-Room i szybki start

- Niniejsze repozytorium jest w **100% clean-room** (nie zawiera żadnych materiałów reverse-engineered, prywatnych specyfikacji ani binariów).
- Automatyczne workflow GitHub Actions ([hygiene-and-clean-room.yml](../.github/workflows/hygiene-and-clean-room.yml) i [ci.yml](../.github/workflows/ci.yml)) sprawdzają higienę clean-room, `cargo fmt`, `cargo clippy -- -D warnings`, testy Rust na Ubuntu i Windows, testy/build Web PWA, build Android APK oraz audyt licencji `cargo-deny`.
- **Wydanie `v1.1.0` (gotowe binaria do pobrania):** [GitHub Releases](https://github.com/iokime/RemoteNovaDesk/releases/latest) — jeden samodzielny plik Windows **`RemoteNovaDesk-windows-x86_64.exe`** (wybór **Client / Host / Client + Host**, sprzętowy enkoder **Media Foundation H.264 / AMD AMF / NVENC / Intel QSV** z fallbackiem OpenH264, obsługa wielu monitorów, pełne skankody klawiatury + polskie znaki, realny mouse drag, diagnostyka Two-STUN + **BYO-TURN RFC 5766**, trwały `config.json`), instalator Windows `.exe` (z opcjonalną rejestracją usługi `RemoteNovaDeskHost`), paczka przenośna Windows `.zip`, serwer VPS Linux `rnova-signal.tar.gz`, statyczna paczka Web PWA `.zip` (pełny handshake **Noise+SIGMA + WebRTC**), Android `.apk` (z wbudowanym natywnym **`librnova_core.so`** ARM64!) oraz `SHA256SUMS.txt`.
- **Zaimplementowane komponenty:** pełna pompa mediów (Windows DXGI `DuplicateOutput` + fallback GDI `BitBlt`, `openh264` BSD-2-Clause, Split-Chroma 4:4:4, `opus-pure` BSD-3-Clause + WASAPI loopback/playback, RTP H.264/Opus przez `str0m`), Privacy Curtain (`WDA_EXCLUDEFROMCAPTURE`), schowek `arboard`, transfer plików BLAKE3, tunel TCP `PortMap` (allowlista), WOL, akcje zasilania, `lettre` SMTP Email OTP + podpisany webhook SMS OTP + routing kodów Remote Assist, zunifikowana aplikacja GUI **`RemoteNovaDesk.exe`** (Client + Host + Client+Host + `--host-headless`), Web PWA (`Noise_NN_25519_ChaChaPoly_SHA256` + CBOR) oraz Android Compose + `jni`.
- **Dalsze kroki (szczegóły w [ROADMAP.md](ROADMAP.md)):** instalator usługi Windows 3-procesowej z `AppContainer`/`uiAccess` i IPC named-pipe, żywa pompa klatek DXGI→NVENC/AMF/oneVPL, most `jni` Android↔`rnova-core`, prezentacja D3D11 Flip Model `ALLOW_TEARING`, `SignPath.io`, Microsoft Store MSIX oraz niezależny audyt kryptograficzny.
