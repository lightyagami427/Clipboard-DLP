"""
UPDATED clipboard_monitor.py
Integrated with enhanced security_callback.py (LRU cache)
Added: Image clipboard support with size limit + OCR text extraction
"""

import win32clipboard
import win32con
import win32gui
import win32api
import time
import threading
import ctypes
import logging
from pathlib import Path
from datetime import datetime
from cryptography.fernet import Fernet
import keyboard
import socket
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.backends import default_backend
import json
import base64
import requests
import hashlib
import uuid
from collections import OrderedDict
import io

try:
    from windows_toasts import Toast, WindowsToaster
    TOAST_AVAILABLE = True
except ImportError:
    TOAST_AVAILABLE = False

# ── Image / OCR dependencies (optional — graceful fallback if not installed)
try:
    from PIL import Image, ImageGrab
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False

try:
    import pytesseract
    # Point to the default Windows install path so it works without editing PATH
    pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
    TESSERACT_AVAILABLE = True
except ImportError:
    TESSERACT_AVAILABLE = False

# ── Image size limits
IMAGE_MAX_BYTES  = 10 * 1024 * 1024   # 10 MB  – images larger than this are skipped
IMAGE_MAX_PIXELS = 4000 * 4000        # 16 MP  – very large canvases are skipped (OCR is slow)

# ── File Scanning limits & config
FILE_MAX_BYTES = 5 * 1024 * 1024      # 5 MB limit
TEXT_EXTENSIONS = {'.txt', '.csv', '.log', '.json', '.xml', '.py', '.js', '.html', '.md', '.sql'}

# Initialize Django environment so the PolicyEngine can read the database
import os
import sys
import django
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "myproject.settings")
try:
    django.setup()
except Exception as e:
    print(f"Failed to setup Django: {e}")

try:
    from security_callback import security_callback
    SECURITY_CALLBACK_AVAILABLE=True
except ImportError:
    SECURITY_CALLBACK_AVAILABLE=False
    print("security_callback.py not found - using default allow-all behavior")


# ==========================================
# LRU CACHE (Fix #8)
# ==========================================

class LRUCache(OrderedDict):
    """
    LRU Cache with maximum size
    Fixes: Detection cache never expires
    """
    def __init__(self, maxsize=1000):
        self.maxsize = maxsize
        super().__init__()
    
    def __setitem__(self, key, value):
        if key in self:
            self.move_to_end(key)
        super().__setitem__(key, value)
        if len(self) > self.maxsize:
            oldest = next(iter(self))
            del self[oldest]
    
    def __getitem__(self, key):
        value = super().__getitem__(key)
        self.move_to_end(key)
        return value


class ClipboardMonitorAgent:
    DJANGO_URL="http://127.0.0.1:8001/api/log"

    def __init__(self):
        self.DJANGO_URL=self.DJANGO_URL
        self.WM_CLIPBOARDUPDATE=0x031D
        self.running=False
        self.hwnd=None
        self.KEY=Fernet.generate_key()
        self.secret_key=Fernet(self.KEY)
        self.last_content=None
        self.ignore_next_paste=False
        self.current_source_app=None
        self.django_public_key = self._load_key("keys/django_public.pem", is_private=False)
        self.agent_private_key = self._load_key("keys/agent_private.pem", is_private=True)
        
        # ✅ UPDATED: LRU Cache instead of unbounded dict
        self.detection_cache = LRUCache(maxsize=1000)
        
        self.current_detection_result=None
        self.is_pasting = False
        self.last_decrypted_text = None
        logging.basicConfig(filename='agent_logs.txt',format='%(asctime)s - %(levelname)s - %(message)s',level=logging.INFO)
        self.logger=logging.getLogger('ClipboardAgent')
        self.logger.info('Clipboard Agent Initialized')
        self.logger.info(f"Key Generated - Secret Key is : {self.secret_key}")
        self.logger.info("✅ Using LRU Cache (max 1000 entries)")
        if TOAST_AVAILABLE:
            self.toaster = WindowsToaster("Clipboard DLP")
        else:
            self.toaster = None

    def _load_key(self, path, is_private=False):
        try:
            with open(path, "rb") as key_file:
                key_data = key_file.read()
                if is_private:
                    return serialization.load_pem_private_key(key_data, password=None, backend=default_backend())
                else:
                    return serialization.load_pem_public_key(key_data, backend=default_backend())
        except Exception as e:
            self.logger.error(f"Failed to load key at {path}: {e}")
            return None
    
    def start(self):
        self.running=True
        keyboard.add_hotkey('ctrl+v', self._on_paste_attempt, suppress=True)
        keyboard.add_hotkey('shift+insert', self._on_paste_attempt, suppress=True)
        monitor_thread=threading.Thread(target=self._message_loop,daemon=True)
        monitor_thread.start()
        self.logger.info('Clipboard Monitoring Started')
        try:
            while self.running:
                time.sleep(1)
        except KeyboardInterrupt:
            self.stop()
    
    def _message_loop(self):
        wc=win32gui.WNDCLASS()
        wc.lpfnWndProc=self._wndproc
        wc.lpszClassName='ClipboardAgent'
        wc.hInstance=win32api.GetModuleHandle(None)

        try:
            win32gui.RegisterClass(wc)
            self.logger.info("Registered Windows Class")
        except:
            pass

        self.hwnd=win32gui.CreateWindow(wc.lpszClassName,"DLPAgent",0,0,0,0,0,win32con.HWND_MESSAGE,0,wc.hInstance,None)
        self.logger.info(f"Created Window - The hwnd id is {self.hwnd}")
        ctypes.windll.user32.AddClipboardFormatListener(self.hwnd)
        win32gui.PumpMessages()
    
    def _wndproc(self,hwnd,msg,wparam,lparam):
        if msg==self.WM_CLIPBOARDUPDATE:
            if self.is_pasting:
                return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)
            
            try:
                active_hwnd=win32gui.GetForegroundWindow()
                source_app=win32gui.GetWindowText(active_hwnd)
                if not source_app.strip():
                    source_app = "Unknown Application"
            except:
                source_app = "Unknown Application"
            time.sleep(0.05)
            self.logger.info(f"message received from os, Source App is {source_app}")
            self._handle_clipboard_changes(source_app)

        elif msg == win32con.WM_DESTROY:
            ctypes.windll.user32.RemoveClipboardFormatListener(self.hwnd)
            win32gui.PostQuitMessage(0)
        
        return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)
    
    def _encrypt_data(self,raw_data):
        try:
            byte_data = raw_data.encode('utf-8')
            cipher_text=self.secret_key.encrypt(byte_data)
            return f"ENC:{cipher_text.decode('utf-8')}"
        except Exception as e:
            self.logger.error(f"Encryption Failed {e}")
            return raw_data
        
    def _decrypt_data(self,enc_data):
        try:
            raw_enc=enc_data.replace("ENC:","")
            byte_enc=raw_enc.encode('utf-8')        
            byte_dec=self.secret_key.decrypt(byte_enc)
            return byte_dec.decode('utf-8')
        except Exception as e:
            self.logger.error(f"Error Occured while Decrypting Data {e}")
            return enc_data

    
    # ──────────────────────────────────────────
    # IMAGE SUPPORT
    # ──────────────────────────────────────────

    def _extract_text_from_clipboard_image(self) -> str | None:
        """
        Grab the image currently on the clipboard, enforce size limits,
        run OCR, and return extracted text (or None if unavailable/too large).
        Called with the clipboard already CLOSED to avoid lock conflicts.
        """
        if not PIL_AVAILABLE:
            self.logger.warning("⚠️ Pillow not installed – image OCR skipped (pip install Pillow)")
            return None
        if not TESSERACT_AVAILABLE:
            self.logger.warning("⚠️ pytesseract not installed – image OCR skipped (pip install pytesseract)")
            return None

        try:
            image = ImageGrab.grabclipboard()
            if image is None:
                return None

            # ── Pixel count limit (avoids slow OCR on huge images)
            w, h = image.size
            if w * h > IMAGE_MAX_PIXELS:
                self.logger.warning(
                    f"🖼️ Image too large ({w}×{h} = {w*h:,} px > {IMAGE_MAX_PIXELS:,} px limit) – skipping OCR"
                )
                return None

            # ── Byte-size limit (estimate via in-memory PNG save)
            with io.BytesIO() as buf:
                image.save(buf, format="PNG")
                byte_size = buf.tell()

            if byte_size > IMAGE_MAX_BYTES:
                self.logger.warning(
                    f"🖼️ Image too large ({byte_size / 1024 / 1024:.1f} MB > "
                    f"{IMAGE_MAX_BYTES / 1024 / 1024:.0f} MB limit) – skipping OCR"
                )
                return None

            self.logger.info(f"🖼️ Image: {w}×{h} px, ~{byte_size/1024:.0f} KB — running OCR...")

            # ── OCR
            ocr_text = pytesseract.image_to_string(image, timeout=10).strip()
            if not ocr_text:
                self.logger.info("🖼️ OCR complete — no text found in image")
                return None

            self.logger.info(f"🖼️ OCR extracted {len(ocr_text)} chars from image")
            return ocr_text

        except RuntimeError as e:
            # pytesseract timeout
            self.logger.error(f"🖼️ OCR timed out: {e}")
            return None
        except Exception as e:
            self.logger.error(f"🖼️ Image OCR failed: {e}")
            return None

    def _run_security_analysis_async(self, plain_text: str, source_app: str, label: str = "TEXT"):
        """Shared async helper: hash-cache → security_callback. Reused for text and image OCR."""
        def _worker():
            try:
                text_hash = hashlib.md5(plain_text.encode()).hexdigest()

                if text_hash in self.detection_cache:
                    self.current_detection_result = self.detection_cache[text_hash]
                    self.logger.info(f"✅ [{label}] Using cached detection result")
                    return

                self.logger.info(f"🔍 [{label}] Running security analysis ({len(plain_text)} chars)...")
                result = security_callback(plain_text, source_app, "Unknown")

                self.detection_cache[text_hash] = result
                self.current_detection_result = result

                self.logger.info(f"✅ [{label}] Detection complete:")
                self.logger.info(f"   Action:   {result['action_status']}")
                self.logger.info(f"   Severity: {result['severity_score']:.2f}")
                self.logger.info(f"   Summary:  {result['summary']}")
                self.logger.info(f"   Cache size: {len(self.detection_cache)}")
            except Exception as e:
                self.logger.error(f"❌ [{label}] Security analysis failed: {e}")

        threading.Thread(target=_worker, daemon=True).start()

    # ──────────────────────────────────────────
    # CLIPBOARD CHANGE HANDLER
    # ──────────────────────────────────────────

    def _handle_clipboard_changes(self, source_app):
        self.current_source_app = source_app
        try:
            win32clipboard.OpenClipboard()
            content    = None
            plain_text = None
            is_image   = False

            if win32clipboard.IsClipboardFormatAvailable(win32clipboard.CF_HDROP):
                # ── File path copied — read contents asynchronously
                files = win32clipboard.GetClipboardData(win32clipboard.CF_HDROP)
                content = f"[FILE-PATHS]\n{files}"
                win32clipboard.CloseClipboard()
                self.logger.info(f"📁 File(s) copied: {files}")
                
                # Filter, read, and analyse
                def _scan_files_and_analyse():
                    combined_text = ""
                    total_read = 0
                    file_names = []
                    
                    for fpath in files:
                        path_obj = Path(fpath)
                        if not path_obj.is_file():
                            continue
                        if path_obj.suffix.lower() not in TEXT_EXTENSIONS:
                            continue
                        try:
                            if path_obj.stat().st_size > FILE_MAX_BYTES:
                                continue
                            with open(path_obj, 'r', encoding='utf-8', errors='ignore') as f:
                                file_content = f.read(FILE_MAX_BYTES - total_read)
                                if file_content:
                                    combined_text += f"\n--- FILE: {path_obj.name} ---\n{file_content}"
                                    total_read += len(file_content)
                                    file_names.append(path_obj.name)
                        except Exception as e:
                            self.logger.error(f"📁 Could not read {path_obj.name}: {e}")
                            
                        if total_read >= FILE_MAX_BYTES:
                            break
                            
                    if combined_text and SECURITY_CALLBACK_AVAILABLE:
                        label = f"FILE({file_names[0] if file_names else '...'})"
                        self._run_security_analysis_async(combined_text, self.current_source_app, label=label)
                
                threading.Thread(target=_scan_files_and_analyse, daemon=True).start()
                return

            elif win32clipboard.IsClipboardFormatAvailable(win32con.CF_UNICODETEXT):
                # ── Plain text copied
                text = win32clipboard.GetClipboardData(win32con.CF_UNICODETEXT)
                if text.startswith("ENC:"):
                    win32clipboard.CloseClipboard()
                    return
                content    = f"[TEXT]\n{text}"
                plain_text = text
                encrypted_text = self._encrypt_data(text)
                self.logger.info(f"encrypted text is {encrypted_text[:50]}...")
                win32clipboard.EmptyClipboard()
                win32clipboard.SetClipboardData(win32clipboard.CF_UNICODETEXT, encrypted_text)
                win32clipboard.CloseClipboard()

            elif (PIL_AVAILABLE and
                  win32clipboard.IsClipboardFormatAvailable(win32con.CF_BITMAP) or
                  win32clipboard.IsClipboardFormatAvailable(win32con.CF_DIB)):
                # ── Image copied — close clipboard first, then grab via PIL
                win32clipboard.CloseClipboard()
                is_image = True
                content  = "[IMAGE]"

            else:
                win32clipboard.CloseClipboard()

            if not content or content == self.last_content:
                return

            self.last_content = content
            self.logger.info(f"Copied From {self.current_source_app}")

            if is_image:
                # OCR runs in background thread to keep the monitor responsive
                def _ocr_and_analyse():
                    ocr_text = self._extract_text_from_clipboard_image()
                    if ocr_text and SECURITY_CALLBACK_AVAILABLE:
                        self._run_security_analysis_async(ocr_text, source_app, label="IMAGE-OCR")
                    elif not ocr_text:
                        self.logger.info("🖼️ No text extracted from image — nothing to analyse")
                threading.Thread(target=_ocr_and_analyse, daemon=True).start()

            elif plain_text and SECURITY_CALLBACK_AVAILABLE:
                self._run_security_analysis_async(plain_text, source_app, label="TEXT")

        except Exception as e:
            try:
                win32clipboard.CloseClipboard()
            except:
                pass
            self.logger.error(f"Error reading clipboard: {e}")
    
    def _evaluate_current_payload(self, destination_app):
        """Helper to check current_detection_result against policy"""
        action = "ALLOWED"
        severity = 0.0
        summary = "No analysis available"
        policy_applied = None
        
        if SECURITY_CALLBACK_AVAILABLE and self.current_detection_result:
            cached_findings = self.current_detection_result.get('findings', [])
            
            from security_callback import PolicyEngine
            policy = PolicyEngine()
            final_decision = policy.evaluate(
                cached_findings,
                self.current_source_app or "Unknown",
                destination_app
            )
            
            action = final_decision['action_status']
            severity = final_decision['severity_score']
            summary = final_decision['summary']
            policy_applied = final_decision.get('policy_applied')
            
        return action, severity, summary, policy_applied

    def _on_paste_attempt(self):
        if self.ignore_next_paste:
            self.ignore_next_paste = False
            return
        
        try:
            self.is_pasting = True
            
            try:
                active_hwnd = win32gui.GetForegroundWindow()
                destination_app = win32gui.GetWindowText(active_hwnd)
                if not destination_app.strip():
                    destination_app = "Unknown Destination"
            except:
                destination_app = "Unknown Destination"
            
            # Policy evaluation applies to ANY copied item (text, image, file)
            action, severity, summary, policy_applied = self._evaluate_current_payload(destination_app)
            
            win32clipboard.OpenClipboard()
            
            if action == 'BLOCKED':
                  self.logger.warning(f"🚫 PASTE BLOCKED!")
                  self.logger.warning(f"   Reason: {summary}")
                  self.logger.warning(f"   Severity: {severity:.2f}")
                  self.logger.warning(f"   Destination: {destination_app}")
                  
                  win32clipboard.EmptyClipboard()
                  win32clipboard.CloseClipboard()
                  self.is_pasting = False
                  
                  threading.Thread(target=self._show_block_popup, args=(summary, severity), daemon=True).start()
                  
                  threading.Thread(
                      target=self._send_to_django,
                      args=(f"[BLOCKED PAYLOAD DUMP]", self.current_source_app, destination_app, severity, action, policy_applied),
                      daemon=True
                  ).start()
                  return
            
            elif action == 'WARNED':
                  self.logger.warning(f"⚠️ PASTE WARNING!")
                  self.logger.warning(f"   Reason: {summary}")
                  self.logger.warning(f"   Severity: {severity:.2f}")
                  threading.Thread(target=self._show_warning_popup, args=(summary, severity), daemon=True).start()
            
            # If allowed or warned, check if we need to decrypt standard text
            if win32clipboard.IsClipboardFormatAvailable(win32clipboard.CF_UNICODETEXT):
                clipboard_text=win32clipboard.GetClipboardData(win32clipboard.CF_UNICODETEXT)
                if clipboard_text.startswith("ENC:"):
                    plain_text=self._decrypt_data(clipboard_text)
                    self.last_decrypted_text = plain_text
                    
                    win32clipboard.EmptyClipboard()
                    win32clipboard.SetClipboardData(win32clipboard.CF_UNICODETEXT, plain_text)
                    win32clipboard.CloseClipboard()
                    
                    self.logger.info(f"Decrypted text ready for paste")
                    self.logger.info(f"Destination: {destination_app}")
                    
                    threading.Thread(
                        target=self._send_to_django,
                        args=(plain_text, self.current_source_app, destination_app, severity, "ALLOWED", policy_applied),
                        daemon=True
                    ).start()
                    
                    self.ignore_next_paste = True
                    keyboard.send('ctrl+v')
                    
                    time.sleep(0.2)
                    
                    def restore_encrypted():
                        time.sleep(0.3)
                        try:
                            win32clipboard.OpenClipboard()
                            win32clipboard.EmptyClipboard()
                            win32clipboard.SetClipboardData(win32con.CF_UNICODETEXT, clipboard_text)
                            win32clipboard.CloseClipboard()
                            self.logger.info("✅ Encrypted clipboard restored")
                        except Exception as e:
                            self.logger.error(f"Failed to restore clipboard: {e}")
                        finally:
                            self.is_pasting = False
                    
                    threading.Thread(target=restore_encrypted, daemon=True).start()
                    return
                else:
                    win32clipboard.CloseClipboard()
            else:
                win32clipboard.CloseClipboard()
            
            # For non-encrypted text, files (CF_HDROP), and images, we just let the OS handle it natively
            self.is_pasting = False
            self.ignore_next_paste = True
            keyboard.send('ctrl+v')

        except Exception as e:
            try:
                win32clipboard.CloseClipboard()
            except:
                pass
            self.is_pasting = False
            self.logger.error(f"Paste intercept failed: {e}")
    
    def _toast(self, headline: str, body: str):
        """Fire a Windows toast notification (non-blocking). Falls back to MessageBox."""
        try:
            if hasattr(self, 'toaster') and self.toaster:
                t = Toast()
                t.text_fields = [headline, body]
                self.toaster.show_toast(t)
            else:
                import ctypes
                ctypes.windll.user32.MessageBoxW(None, body, headline, 0x40010)
        except Exception as e:
            self.logger.error(f"❌ Toast notification failed: {e}")

    def _show_block_popup(self, summary, severity):
        """Show a BLOCK toast — copy has been denied."""
        headline = "Clipboard DLP — Paste Blocked"
        body     = (
            f"Sensitive data detected and blocked.\n"
            f"{summary}\n"
            f"Severity: {severity*100:.0f}%"
        )
        self._toast(headline, body)
        self.logger.info("✅ Block notification shown")

    def _show_warning_popup(self, summary, severity):
        """Show a WARN toast — paste continues but user is alerted."""
        headline = "Clipboard DLP — Warning"
        body     = (
            f"Potentially sensitive data pasted.\n"
            f"{summary}\n"
            f"Severity: {severity*100:.0f}%"
        )
        self._toast(headline, body)
        self.logger.info("✅ Warning notification shown")
    
    def _send_to_django(self,copied_text,source_app,dest_app,severity_score=0.0,action_status="ALLOWED",policy_applied=None): # updated
        try:
            self.logger.info(f"\n📡 Preparing to send to Django...")
            system_name = socket.gethostname()
            payload = {
                "hostname": system_name,
                "sapp": source_app,
                "data": copied_text,
                "dapp": dest_app,
                "timestamp": time.time(),
                "severity_score": severity_score,
                "action_status": action_status,
                "policy_applied": policy_applied, # updated
                "nonce": str(uuid.uuid4()),
            }
            self.logger.info(f"📦 Original Payload:")
            self.logger.info(f"   Hostname: {system_name}")
            self.logger.info(f"   Source: {source_app}")
            self.logger.info(f"   Destination: {dest_app}")
            self.logger.info(f"   Data length: {len(copied_text)} chars")
            self.logger.info(f"   Severity: {severity_score:.2f}")
            self.logger.info(f"   Action: {action_status}")
            payload_json = json.dumps(payload)
            payload_bytes = payload_json.encode('utf-8')
            
            session_key = Fernet.generate_key()
            session_cipher = Fernet(session_key)
            encrypted_payload = session_cipher.encrypt(payload_bytes)
            
            encrypted_session_key = self.django_public_key.encrypt(
                session_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            signature = self.agent_private_key.sign(
                payload_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            
            secure_package = {
                "encrypted_session_key": base64.b64encode(encrypted_session_key).decode('utf-8'),
                "encrypted_payload": base64.b64encode(encrypted_payload).decode('utf-8'),
                "signature": base64.b64encode(signature).decode('utf-8'),
                "sender": payload["hostname"]
            }
            
            self.logger.info(f"📡 Sending encrypted payload to {self.DJANGO_URL}...")
            try:
                response = requests.post(
                    self.DJANGO_URL,
                    json=secure_package,
                    timeout=5
                )
                
                if response.status_code == 201 or response.status_code == 200:
                    result = response.json()
                    self.logger.info(f"✅ Payload sent successfully")
                else:
                    self.logger.error(f"❌ Server error: {response.status_code}")
                    
            except requests.exceptions.ConnectionError:
                self.logger.error("❌ Cannot connect to Django server!")

        except Exception as e:
            self.logger.error(f"Failed to send payload: {e}")

    def stop(self):
        """Stop monitoring"""
        self.running = False
        if self.hwnd:
            win32gui.PostMessage(self.hwnd, win32con.WM_DESTROY, 0, 0)
        self.logger.info("🛑 Clipboard monitoring stopped")

if __name__ == "__main__":
    print("=" * 60)
    print("  🔐 CLIPBOARD DLP - ENCRYPTED AGENT")
    print("=" * 60)
    print()
    print("🔑 Encryption:")
    print("   • Clipboard: Fernet (Symmetric)")
    print("   • Payload: Hybrid RSA-2048 + Fernet")
    print()
    if SECURITY_CALLBACK_AVAILABLE:
        print("   • Security Callback: ✅ Loaded")
    else:
        print("   • Security Callback: ⚠️ Not found")
    print(f"🖼️ Image OCR:")
    print(f"   • Pillow:      {'✅ Available' if PIL_AVAILABLE else '❌ Not installed — pip install Pillow'}")
    print(f"   • pytesseract: {'✅ Available' if TESSERACT_AVAILABLE else '❌ Not installed — pip install pytesseract'}")
    print(f"   • Max image size: {IMAGE_MAX_BYTES // 1024 // 1024} MB / {IMAGE_MAX_PIXELS:,} px")
    print("📡 Django Server: http://127.0.0.1:8001")
    print("✅ LRU Cache: Max 1000 entries")
    print(f"🔔 Notifications: {'✅ windows-toasts (native WinRT)' if TOAST_AVAILABLE else '⚠️ Fallback to MessageBox'}")
    print("💡 Press Ctrl+C to stop")
    print()

    agent = ClipboardMonitorAgent()
    agent.start()