# -*- coding: utf-8 -*-

# --- 1. 라이브러리 임포트 ---
import os
import sys
import re
import json
import base64
import html
import logging
import datetime
import ipaddress
import sqlite3
import hashlib
import threading
import io
import csv
import time
import hmac
import subprocess
from typing import Dict
from urllib.parse import urlparse, parse_qs, unquote_plus
from multiprocessing import Process, Queue
import pickle


# --- 설치가 필요한 라이브러리 임포트 ---
from flask import Flask, request, jsonify, render_template_string, Response, send_from_directory
from email import message_from_string, utils as email_utils
from email.message import Message
from email.header import decode_header
from dotenv import load_dotenv, find_dotenv, set_key
import requests
from bs4 import BeautifulSoup
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from datasketch import MinHash

# ==============================================================================
# 2. 전역 설정 및 초기화
# ==============================================================================
load_dotenv(find_dotenv())

logger = logging.getLogger("EmailAnalysisAPI")
logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)-8s [%(name)-20s] %(message)s', stream=sys.stdout)

VT_API_KEY = os.environ.get("VT_API_KEY", "YOUR_VIRUSTOTAL_API_KEY_HERE")
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY")
WHITELIST_DOMAINS_STR = os.environ.get('WHITELIST_DOMAINS_LIST', "")
ALLOWED_IPS_STR = os.environ.get('ALLOWED_IPS', '127.0.0.1')
GITHUB_WEBHOOK_SECRET = os.environ.get("GITHUB_WEBHOOK_SECRET")

DB_FILE = "analysis_cache.db"
LOG_DB_FILE = "statistics_log.db"
ENV_FILE = find_dotenv()

app = Flask(__name__, template_folder='templates')
logger.info("Email Analysis API 서버 초기화 시작.")

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

if not GEMINI_API_KEY:
    logger.warning("GEMINI_API_KEY가 .env 파일에 설정되지 않았습니다. AI 해설 기능이 비활성화됩니다.")
else:
    logger.info("Gemini API 키 로드 완료.")

if not GITHUB_WEBHOOK_SECRET:
    logger.warning("GITHUB_WEBHOOK_SECRET이 .env 파일에 설정되지 않았습니다. 자동 업데이트 엔드포인트가 비활성화됩니다.")

VT_URL_SUBMIT_ENDPOINT = "https://www.virustotal.com/api/v3/urls"
VT_ANALYSIS_REPORT_ENDPOINT_TEMPLATE = "https://www.virustotal.com/api/v3/analyses/{analysis_id}"
SPAMSCANNER_SERVICE_URL = "http://127.0.0.1:3000/scan"

g_whitelisted_domains = {d.strip().lower() for d in WHITELIST_DOMAINS_STR.split(',') if d.strip()}
if g_whitelisted_domains:
    logger.info(f"화이트리스트 도메인 로드 완료 ({len(g_whitelisted_domains)}개): {g_whitelisted_domains}")

g_allowed_ips = {ip.strip() for ip in ALLOWED_IPS_STR.split(',')}
logger.info(f"허용된 IP 주소 로드 완료: {g_allowed_ips}")

CAMPAIGN_HOSTNAME = os.environ.get('CAMPAIGN_HOSTNAME', 'training.example.com')

tasks = {}
tasks_lock = threading.Lock()

# ==============================================================================
# 2.5. 보안 기능 (IP 화이트리스트 방화벽)
# ==============================================================================
@app.before_request
def limit_remote_addr():
    if request.endpoint and request.endpoint in ['health_check', 'update_from_github', 'static', 'admin_page', 'download_csv', 'download_log_csv', 'manage_whitelist', 'get_admin_logs']:
        return
    if '*' in g_allowed_ips:
        return
    if request.remote_addr not in g_allowed_ips:
        logger.warning(f"차단된 IP 접근 시도: {request.remote_addr} (허용 목록: {g_allowed_ips})")
        return jsonify({"error": "Access denied: Your IP address is not allowed."}), 403

# ==============================================================================
# 3. 데이터베이스 및 캐시 관련 함수 (Simhash -> 기본 Hash로 복원)
# ==============================================================================
def init_db():
    try:
        conn = sqlite3.connect(DB_FILE, check_same_thread=False)
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS analysis_cache (
                cache_key TEXT PRIMARY KEY,
                original_analysis_json TEXT NOT NULL,
                manual_classification TEXT,
                created_at TEXT NOT NULL,
                sender TEXT,
                subject TEXT
            )
        ''')
        conn.commit()
        conn.close()
        logger.info(f"캐시 데이터베이스 '{DB_FILE}'가 성공적으로 초기화되었습니다.")
    except sqlite3.Error as e:
        logger.error(f"캐시 데이터베이스 초기화 실패: {e}")
        sys.exit(1)

def init_log_db():
    try:
        conn = sqlite3.connect(LOG_DB_FILE, check_same_thread=False)
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS statistics_log (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                cache_key TEXT NOT NULL,
                sender TEXT,
                subject TEXT,
                is_cache_hit INTEGER NOT NULL,
                ai_classification TEXT,
                manual_classification TEXT,
                is_verified INTEGER DEFAULT 0,
                is_match INTEGER
            )
        ''')
        conn.commit()
        conn.close()
        logger.info(f"통계 로그 데이터베이스 '{LOG_DB_FILE}'가 성공적으로 초기화되었습니다.")
    except sqlite3.Error as e:
        logger.error(f"통계 로그 데이터베이스 초기화 실패: {e}")
        sys.exit(1)

def generate_cache_key(parsed_data: dict) -> str:
    """[수정됨] 발신 IP, 발신자 메일, 제목을 기준으로 고유 캐시 키를 생성합니다."""
    sender_ip = parsed_data.get('sender_ip', 'N/A').strip()
    sender_email = parsed_data.get('from', '').strip()
    subject = parsed_data.get('subject', '').strip()
    
    # 세 가지 핵심 정보를 조합하여 키 생성
    key_string = f"{sender_ip}|{sender_email}|{subject}"
    
    return hashlib.sha256(key_string.encode('utf-8')).hexdigest()



def get_cached_row(cache_key: str) -> dict or None:
    """[수정됨] 이제 Simhash 대신 cache_key로 직접 조회합니다."""
    try:
        conn = sqlite3.connect(DB_FILE, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM analysis_cache WHERE cache_key = ?", (cache_key,))
        row = cursor.fetchone()
        conn.close()
        if row:
            logger.info(f"캐시 히트! DB에서 이전 분석 결과를 찾았습니다. (Key: {cache_key[:10]}...)")
            return dict(row)
    except sqlite3.Error as e:
        logger.error(f"캐시 조회 중 DB 오류 발생: {e}")
    return None


# 중복 정의된 set_cached_response 함수 중 하나를 아래 내용으로 통일하고,
# save_analysis_to_cache 함수는 삭제합니다.
def set_cached_response(cache_key: str, analysis_data: dict, parsed_data: dict):
    """[수정됨] 분석 결과를 캐시에 저장합니다."""
    try:
        conn = sqlite3.connect(DB_FILE, check_same_thread=False)
        cursor = conn.cursor()
        analysis_json_str = json.dumps(analysis_data, ensure_ascii=False)
        created_at = datetime.datetime.now().isoformat()
        sender = parsed_data.get('from', '')
        subject = parsed_data.get('subject', '')
        
        # 관리자 페이지용 sender, subject를 함께 저장
        cursor.execute(
            "INSERT OR REPLACE INTO analysis_cache (cache_key, original_analysis_json, manual_classification, created_at, sender, subject) VALUES (?, ?, ?, ?, ?, ?)",
            (cache_key, analysis_json_str, None, created_at, sender, subject)
        )
        conn.commit()
        conn.close()
        logger.info(f"새 분석 결과를 캐시에 저장했습니다. (Key: {cache_key[:10]}...)")
    except sqlite3.Error as e:
        logger.error(f"캐시 저장 중 DB 오류 발생: {e}")



def log_initial_request(cache_key: str, parsed_data: dict) -> int:
    try:
        conn = sqlite3.connect(LOG_DB_FILE, check_same_thread=False)
        cursor = conn.cursor()
        timestamp = datetime.datetime.now().isoformat()
        sender = parsed_data.get('from', '')
        subject = parsed_data.get('subject', '')
        cursor.execute(
            "INSERT INTO statistics_log (timestamp, cache_key, sender, subject, is_cache_hit) VALUES (?, ?, ?, ?, ?)",
            (timestamp, cache_key, sender, subject, 0)
        )
        log_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return log_id
    except sqlite3.Error as e:
        logger.error(f"초기 통계 로그 기록 중 DB 오류 발생: {e}")
        return -1

def update_log_with_final_result(log_id: int, ai_classification: str, is_cache_hit: bool):
    if log_id == -1: return
    try:
        conn = sqlite3.connect(LOG_DB_FILE, check_same_thread=False)
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE statistics_log SET ai_classification = ?, is_cache_hit = ? WHERE log_id = ?",
            (ai_classification, 1 if is_cache_hit else 0, log_id)
        )
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        logger.error(f"AI 결과로 통계 로그 업데이트 중 DB 오류 발생: {e}")

def update_log_with_manual_result(cache_key: str, new_classification: str):
    try:
        conn = sqlite3.connect(LOG_DB_FILE, check_same_thread=False)
        cursor = conn.cursor()
        cursor.execute("SELECT log_id, ai_classification FROM statistics_log WHERE cache_key = ? ORDER BY timestamp DESC LIMIT 1", (cache_key,))
        log_row = cursor.fetchone()
        if log_row:
            log_id, ai_class = log_row
            is_match = 1 if ai_class == new_classification else 0
            cursor.execute(
                "UPDATE statistics_log SET manual_classification = ?, is_verified = 1, is_match = ? WHERE log_id = ?",
                (new_classification, is_match, log_id)
            )
            conn.commit()
        conn.close()
    except sqlite3.Error as e:
        logger.error(f"수동 분류로 통계 로그 업데이트 중 DB 오류: {e}")



# ==============================================================================
# 4. 핵심 기능 함수 (변경 없음)
# ==============================================================================
def decode_mime_header(header_string: str) -> str:
    if not header_string: return ""
    try:
        decoded_parts = []
        for text_bytes, charset in decode_header(header_string):
            if isinstance(text_bytes, bytes):
                try:
                    decoded_parts.append(text_bytes.decode(charset or 'utf-8', errors='replace'))
                except LookupError:
                    decoded_parts.append(text_bytes.decode('latin-1', errors='replace'))
            else:
                decoded_parts.append(str(text_bytes))
        return "".join(decoded_parts)
    except Exception as e:
        logger.error(f"MIME 헤더 디코딩 중 예외 발생: {e}")
        return header_string

def unwrap_fireeye_url(url_string: str, depth=0, max_depth=5) -> str:
    if depth > max_depth:
        logger.warning(f"URL 언래핑 최대 깊이({max_depth}) 도달: {url_string}")
        return url_string
    try:
        temp_url = html.unescape(url_string)
        parsed = urlparse(temp_url)
        query_params = parse_qs(parsed.query)
        if "protect2.fireeye.com" in parsed.netloc and 'u' in query_params:
            unwrapped = unquote_plus(query_params['u'][0])
            logger.info(f"FireEye URL 언래핑: '{url_string[:70]}...' -> '{unwrapped[:70]}...'")
            return unwrap_fireeye_url(unwrapped, depth + 1)
        if "safelinks.protection.outlook.com" in parsed.netloc and 'url' in query_params:
            unwrapped = unquote_plus(query_params['url'][0])
            logger.info(f"Outlook SafeLink 언래핑: '{url_string[:70]}...' -> '{unwrapped[:70]}...'")
            return unwrap_fireeye_url(unwrapped, depth + 1)
        return url_string
    except Exception as e:
        logger.error(f"URL 언래핑 중 오류 발생 ('{url_string}'): {e}")
        return url_string

def parse_eml(eml_content: str) -> dict:
    msg = message_from_string(eml_content)
    sender_ip = None
    received_headers = msg.get_all('Received', [])
    ip_pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
    for header in reversed(received_headers):
        matches = ip_pattern.findall(header)
        for ip_str in matches:
            try:
                ip_addr = ipaddress.ip_address(ip_str)
                if ip_addr.is_global and not ip_addr.is_private:
                    sender_ip = str(ip_addr)
                    break
            except ValueError:
                continue
        if sender_ip:
            break
    plain_text_body = ""
    html_body = ""
    initial_urls = set()
    for part in msg.walk():
        if part.is_multipart() or part.get('Content-Disposition', '').startswith('attachment'):
            continue
        try:
            payload = part.get_payload(decode=True)
            if not payload:
                continue
            charset = part.get_content_charset() or 'utf-8'
            part_text = payload.decode(charset, errors='replace')
            if 'text/html' in part.get_content_type():
                html_body += part_text
            elif 'text/plain' in part.get_content_type():
                plain_text_body += part_text
        except Exception as e:
            logger.warning(f"EML 파트 디코딩/처리 중 오류: {e}")
    if html_body:
        href_pattern = re.compile(r'<a\s+(?:[^>]*?\s+)?href="([^"]*)"', re.IGNORECASE)
        initial_urls.update(href_pattern.findall(html_body))
    if not initial_urls and plain_text_body:
        url_pattern = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)
        initial_urls.update(url_pattern.findall(plain_text_body))
    valid_urls = {url for url in initial_urls if url.strip().lower().startswith(('http://', 'https://'))}
    final_body_text = plain_text_body.strip()
    if not final_body_text and html_body:
        text_from_html = re.sub(r'<style.*?</style>', '', html_body, flags=re.DOTALL | re.IGNORECASE)
        text_from_html = re.sub(r'<script.*?</script>', '', text_from_html, flags=re.DOTALL | re.IGNORECASE)
        text_from_html = re.sub(r'<[^>]+>', ' ', text_from_html)
        final_body_text = html.unescape(" ".join(text_from_html.split())).strip()
    unwrapped_urls = {unwrap_fireeye_url(url) for url in valid_urls}
    all_headers_str = "\n".join([f"{k}: {v}" for k, v in msg.items()])
    return {
        "from": decode_mime_header(msg.get("From", "")), "subject": decode_mime_header(msg.get("Subject", "")),
        "sender_ip": sender_ip, "body": final_body_text, "unwrapped_urls": list(unwrapped_urls),
        "all_headers_str": all_headers_str
    }

def scrape_url_content_worker(url: str, result_queue: Queue):
    try:
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'}
        response = requests.get(url, headers=headers, timeout=10, allow_redirects=True)
        response.raise_for_status()
        soup = BeautifulSoup(response.content, 'lxml')
        for script_or_style in soup(["script", "style"]):
            script_or_style.decompose()
        title = soup.title.string if soup.title else "No Title"
        body_text = soup.body.get_text(separator=' ', strip=True) if soup.body else ""
        scraped_content = f"Page Title: {title}\n\nBody Content:\n{body_text}"
        result_queue.put(scraped_content[:4000])
    except requests.RequestException as e:
        result_queue.put(f"URL 접속 실패: 네트워크 오류 ({type(e).__name__})")
    except Exception as e:
        result_queue.put(f"URL 콘텐츠 처리 실패: 내부 오류 ({type(e).__name__})")

def safe_scrape_url(url: str) -> str:
    result_queue = Queue()
    process = Process(target=scrape_url_content_worker, args=(url, result_queue))
    try:
        process.start()
        process.join(timeout=20)
        if process.is_alive():
            process.terminate()
            process.join()
            logger.warning(f"URL 스크래핑 작업 시간 초과: {url[:80]}...")
            return "URL 접속 시간 초과 (20초)"
        if not result_queue.empty():
            return result_queue.get()
        else:
            return "URL 분석 중 알 수 없는 오류 발생"
    except Exception as e:
        logger.error(f"안전한 스크래핑 실행 중 예외 발생: {e}")
        return f"URL 분석 실행 중 오류 발생: {type(e).__name__}"
    finally:
        process.close()

def call_spamscanner_service(eml_content: str) -> dict:
    try:
        headers = {'Content-Type': 'text/plain'}
        response = requests.post(SPAMSCANNER_SERVICE_URL, data=eml_content.encode('utf-8'), headers=headers, timeout=15)
        response.raise_for_status()
        logger.info("SpamScanner 서비스로부터 성공적으로 응답을 받았습니다.")
        return response.json()
    except requests.exceptions.RequestException as e:
        logger.error(f"SpamScanner 서비스({SPAMSCANNER_SERVICE_URL}) 호출 실패: {e}")
        return {"is_spam": False, "report": {"error": f"SpamScanner service unavailable: {e}"}}

def run_virustotal_check(url: str) -> bool:
    if not VT_API_KEY or "YOUR_VIRUSTOTAL_API_KEY_HERE" in VT_API_KEY:
        logger.debug("VT API 키 미설정. VirusTotal 검사를 건너뜁니다.")
        return False
    headers = {"x-apikey": VT_API_KEY}
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    try:
        logger.info(f"VirusTotal URL 리포트 조회: {url[:80]}...")
        response = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers, timeout=20)
        if response.status_code == 404:
             logger.info(f"'{url[:80]}...'은(는) VT에 분석 기록 없음. 새로 분석 요청.")
             requests.post("https://www.virustotal.com/api/v3/urls", headers=headers, data={'url': url}, timeout=20)
             return False
        response.raise_for_status()
        result = response.json()
        stats = result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious_hits = stats.get("malicious", 0)
        if malicious_hits >= 2:
            logger.warning(f"VirusTotal 악성 탐지: '{url[:80]}...' ({malicious_hits} hits)")
            return True
    except requests.RequestException as e:
        logger.error(f"VirusTotal API 요청 중 오류 발생: {e}")
    except Exception as e:
        logger.error(f"VirusTotal 결과 처리 중 예외 발생: {e}")
    return False

def get_gemini_explanation(classification: str, eml_data: dict, vt_hits: int, scanner_report: dict, is_whitelisted: bool, is_campaign: bool, scraped_content: str) -> str:
    if not GEMINI_API_KEY:
        return "<h3>AI 분석 실패</h3><p>AI 해설 기능이 비활성화되었습니다 (API 키 미설정).</p>"
    try:
        email_body_for_model = eml_data.get('body', '')[:2000]
        headers_for_model = eml_data.get('all_headers_str', '헤더 정보 없음')[:2000]
        prompt = f"""
        당신은 최고의 이메일 보안 분석 전문가입니다. 다음 정보와 지침에 따라 이메일의 위험도를 분석하고 최종 결론을 제시해주세요.
        [이메일 분석 정보]
        - 1차 분류: "{classification}"
        - 발신자: {eml_data.get('from', 'N/A')}
        - 제목: {eml_data.get('subject', 'N/A')}
        - VirusTotal 악성 URL 탐지 수: {vt_hits} 개
        - 사전 규칙 분석: 화이트리스트 해당={"예" if is_whitelisted else "아니요"}, 캠페인 해당={"예" if is_campaign else "아니요"}
        - 이메일 헤더 (일부): --- {headers_for_model} ---
        - 이메일 본문 (일부): --- {email_body_for_model} ---
        - URL 접속 후 웹페이지 내용 (일부): --- {scraped_content} ---

        [분석을 위한 핵심 지침]
        1.  **URL 스크래핑 결과 해석:** '웹페이지 내용'은 자바스크립트 실행이나 리캡차(reCAPTCHA) 인증을 통과하지 못하는 단순 분석기의 결과입니다. 만약 페이지 내용이 **보안 문자 요구, 에러 메시지, 로그인 페이지만 표시되는 등 비정상적이라면, 이는 악성 페이지가 분석을 회피하려는 강력한 증거**로 간주해야 합니다.
        2.  **판단 우선순위:** 스크래핑 내용이 불분명할 경우, 내용 자체에 의존하지 마십시오. 대신 **URL 주소 자체의 형태(예: 의심스러운 도메인, 긴 무작위 문자열), 이메일 본문의 설득 논리, 발신자 정보** 등 다른 단서의 중요도를 높여 최종 판단을 내려야 합니다.
        3.  **'정상' 분류 신뢰도:** 1차 분류의 "정상"은 단순히 이전에 탐지된 패턴이 없음을 의미하므로, 새로운 위협일 가능성을 항상 열어두고 분석하십시오.

        [요청사항]
        위 정보와 지침을 종합하여 아래 형식에 맞춰 답변해주세요.

        1.  **핵심 분석 요약**
            보안 담당자가 인지해야 할 핵심 위협 요소와 분석 근거를 2-3문장으로 요약.
        2.  **Gemini 최종 분류 제안**
            - 제안 분류: [피싱, 스팸, 악성코드 중 가장 타당한 분류 하나를 제안 (뚜렷한 피싱 위험을 확인하지 못하면 스팸)]
            - 핵심 근거: [분석 지침에 따라 판단한 이유를 다섯 문장으로 간결하게 설명. 특히 스크래핑 결과가 비정상적일 경우, 그 사실을 근거로 포함할 것.]
        """
        model_name = "gemini-2.5-flash-lite-preview-06-17"
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent?key={GEMINI_API_KEY}"
        payload = {"contents": [{"parts": [{"text": prompt}]}]}
        headers = {'Content-Type': 'application/json'}
        logger.info(f"Gemini API ({model_name})에 해설 요청 시작...")
        response = requests.post(url, headers=headers, json=payload, timeout=90)
        response.raise_for_status()
        api_response = response.json()
        gemini_text_response = api_response.get('candidates', [{}])[0].get('content', {}).get('parts', [{}])[0].get('text', '')
        logger.info("Gemini API로부터 텍스트 응답 수신 완료.")
        return gemini_text_response.strip()
    except requests.RequestException as e:
        logger.error(f"Gemini API 요청 중 네트워크 오류 발생: {e}")
        return f"<h3>AI 분석 실패</h3><p>네트워크 오류로 인해 AI 해설을 생성하지 못했습니다. (오류: {type(e).__name__})</p>"
    except Exception as e:
        logger.error(f"Gemini API 호출 또는 응답 처리 중 예외 발생: {e}", exc_info=True)
        return f"<h3>AI 분석 실패</h3><p>내부 오류로 인해 AI 해설을 생성하지 못했습니다. (오류: {type(e).__name__})</p>"

def determine_initial_classification(scanner_result: dict, vt_malicious_count: int, eml_data: dict) -> str:
    sender_full = eml_data.get("from", "")
    sender_domain = ""
    if sender_full:
        _, email_addr = email_utils.parseaddr(sender_full)
        if '@' in email_addr:
            sender_domain = email_addr.split('@')[-1].lower()
    if sender_domain in g_whitelisted_domains and not scanner_result.get('is_spam'):
        logger.info(f"1차 분류: 화이트리스트 도메인('{sender_domain}') 및 스캐너 '정상' 판정 -> '오신고(WL)'")
        return "오신고(WL)"
    urls = eml_data.get("unwrapped_urls", [])
    if any(CAMPAIGN_HOSTNAME in url for url in urls):
        logger.info(f"1차 분류: 캠페인 URL('{CAMPAIGN_HOSTNAME}') 패턴 일치 -> '캠페인'")
        return "캠페인"
    if vt_malicious_count > 0:
        logger.info(f"1차 분류: VirusTotal에서 {vt_malicious_count}개의 악성 URL 탐지 -> '피싱(VT)'")
        return "피싱(VT)"
    if scanner_result.get('is_spam'):
        report = scanner_result.get('report', {})
        if report.get('virus', {}).get('is_virus'):
            logger.info("1차 분류: Spam Scanner '바이러스' 탐지 -> '악성코드'")
            return "악성코드"
        if report.get('phishing', {}).get('is_phishing'):
            logger.info("1차 분류: Spam Scanner '피싱' 탐지 -> '피싱'")
            return "피싱"
        logger.info("1차 분류: Spam Scanner '스팸' 탐지 -> '스팸'")
        return "스팸"
    logger.info("1차 분류: 모든 악성 규칙에 해당하지 않음 -> '정상'")
    return "정상"

# ==============================================================================
# 5. 비동기 분석 및 작업 정리 함수
# ==============================================================================

def process_analysis_in_background(task_id: str, eml_content: str):
    with app.app_context():
        logger.info(f"백그라운드 작업 시작: {task_id}")
        final_result = None
        try:
            # 1. 이메일 파싱
            parsed_data = parse_eml(eml_content)
            
            # 2. [수정됨] 새로운 방식으로 캐시 키 생성
            cache_key = generate_cache_key(parsed_data)

            # 3. 로그 기록
            log_id = log_initial_request(cache_key, parsed_data)

            # 4. [수정됨] 직접 Key로 캐시 조회
            cached_row = get_cached_row(cache_key)
            
            # 5. 캐시 히트(Cache Hit) 시 처리
            if cached_row:
                logger.info(f"작업 {task_id}: 캐시 히트! DB에서 이전 분석 결과를 사용합니다.")
                final_result = json.loads(cached_row['original_analysis_json'])
                final_result['cached_result'] = True # 캐시 사용 여부 플래그
                
                # 관리자가 수동으로 분류한 내용이 있으면 그 결과를 최종 결과로 사용
                if cached_row['manual_classification']:
                    final_result['classification'] = cached_row['manual_classification']
                    final_result['gpt_analysis'] = f"관리자가 '{cached_row['manual_classification']}'(으)로 분류 완료한 내용입니다."
                
                update_log_with_final_result(log_id, final_result['classification'], is_cache_hit=True)

                with tasks_lock:
                    tasks[task_id]['status'] = 'completed'
                    tasks[task_id]['result'] = final_result
                    tasks[task_id]['timestamp_completed'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
                return

            # --- 6. 캐시 미스(Cache Miss) 시 신규 분석 진행 ---
            
            scanner_result = call_spamscanner_service(eml_content)
            vt_malicious_count = 0
            malicious_urls_found = set()
            
            all_unwrapped_urls = parsed_data.get("unwrapped_urls", [])
            valid_urls_for_vt = [url for url in all_unwrapped_urls if url.startswith(('http://', 'https://'))]

            if valid_urls_for_vt:
                logger.info(f"VT 검사 시작 (유효한 URL {len(valid_urls_for_vt)}개)...")
                for i, url in enumerate(valid_urls_for_vt):
                    if run_virustotal_check(url):
                        vt_malicious_count += 1
                        malicious_urls_found.add(url)
                    # VT API 정책(분당 4회) 준수를 위한 대기 시간
                    if i < len(valid_urls_for_vt) - 1:
                        time.sleep(16)
            
            scanner_suspicious_urls = scanner_result.get('report', {}).get('phishing', {}).get('suspicious_urls', [])
            if scanner_suspicious_urls:
                malicious_urls_found.update(scanner_suspicious_urls)

            initial_class = determine_initial_classification(scanner_result, vt_malicious_count, parsed_data)
            final_classification = initial_class
            gemini_explanation = "로직에 의한 자동 분류"
            scraped_content_for_gemini = "N/A"

            # 명확한 케이스가 아닐 경우에만 Gemini AI 분석 수행
            if initial_class not in ["오신고(WL)", "캠페인", "피싱(VT)"]:
                safe_urls = [url for url in valid_urls_for_vt if url not in malicious_urls_found]
                scraped_contents = []
                if safe_urls:
                    logger.info(f"안전한 URL {len(safe_urls)}개에 대해 스크래핑 시작...")
                    for url in safe_urls:
                        scraped_contents.append(f"--- URL: {url} ---\n{safe_scrape_url(url)}")
                
                scraped_content_for_gemini = "\n\n".join(scraped_contents) if scraped_contents else "안전한 URL이 없거나 접속에 실패했습니다."

                sender_full = parsed_data.get("from", "")
                sender_domain = ""
                if sender_full and '@' in sender_full:
                    sender_domain = sender_full.split('@')[-1].lower().rstrip('>')
                
                is_whitelisted_sender = sender_domain in g_whitelisted_domains
                is_campaign_mail = any(CAMPAIGN_HOSTNAME in url for url in parsed_data.get("unwrapped_urls", []))

                gemini_explanation = get_gemini_explanation(
                    initial_class, parsed_data, vt_malicious_count, 
                    scanner_result.get('report', {}), is_whitelisted_sender, is_campaign_mail,
                    scraped_content=scraped_content_for_gemini
                )

                # Gemini 응답에서 최종 분류 제안 추출
                keywords = ["피싱", "스팸", "악성코드", "정상", "오신고"]
                match = re.search(r"제안 분류:[\s*\[\]**]*(" + "|".join(keywords) + r")", gemini_explanation)
                if match:
                    gemini_suggestion = (match.group(1) or match.group(2)).strip()
                    logger.info(f"Gemini가 '{gemini_suggestion}'(으)로 최종 분류를 제안했습니다.")
                    final_classification = gemini_suggestion
                else:
                    logger.warning("Gemini 응답에서 제안 분류를 찾지 못해 1차 분류를 최종 결과로 사용합니다.")
            
            # 최종 분석 결과 정리
            final_result = {
                "classification": final_classification,
                "sender_ip": parsed_data.get("sender_ip"),
                "unwrapped_urls": parsed_data.get("unwrapped_urls"),
                "malicious_urls": list(malicious_urls_found),
                "sender": parsed_data.get("from"),
                "subject": parsed_data.get("subject"),
                "details": {
                    "spam_scanner_result": scanner_result,
                    "virustotal_malicious_hits": vt_malicious_count,
                    "scraped_url_content": scraped_content_for_gemini
                },
                "gpt_analysis": gemini_explanation,
                "cache_key": cache_key,
                "cached_result": False,
                "headers": parsed_data.get("all_headers_str") 
            }
            
            # 7. [수정됨] 단순화된 함수로 새 분석 결과를 캐시에 저장
            set_cached_response(cache_key, final_result, parsed_data)
            update_log_with_final_result(log_id, final_classification, is_cache_hit=False)
            
            # 8. 비동기 작업 결과 업데이트
            with tasks_lock:
                tasks[task_id]['status'] = 'completed'
                tasks[task_id]['result'] = final_result
                tasks[task_id]['timestamp_completed'] = datetime.datetime.now(datetime.timezone.utc).isoformat()

        except Exception as e:
            logger.error(f"백그라운드 작업 {task_id} 처리 중 예외 발생: {e}", exc_info=True)
            with tasks_lock:
                tasks[task_id]['status'] = 'failed'
                tasks[task_id]['result'] = {"error": "분석 중 오류가 발생했습니다.", "details": str(e)}
                tasks[task_id]['timestamp_completed'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
def cleanup_old_tasks():
    while True:
        try:
            time.sleep(3600)
            now = datetime.datetime.now(datetime.timezone.utc)
            one_hour_ago = now - datetime.timedelta(hours=1)
            tasks_to_delete = []
            with tasks_lock:
                for task_id, task_data in tasks.items():
                    if task_data.get('status') in ['completed', 'failed']:
                        completed_time_str = task_data.get('timestamp_completed')
                        if completed_time_str:
                            completed_time = datetime.datetime.fromisoformat(completed_time_str)
                            if completed_time < one_hour_ago:
                                tasks_to_delete.append(task_id)
                if tasks_to_delete:
                    logger.info(f"오래된 작업 {len(tasks_to_delete)}개를 정리합니다: {tasks_to_delete}")
                    for task_id in tasks_to_delete:
                        if task_id in tasks:
                            del tasks[task_id]
        except Exception as e:
            logger.error(f"작업 정리 스레드에서 오류 발생: {e}")

def cleanup_old_logs():
    while True:
        try:
            time.sleep(86400)
            six_months_ago = (datetime.datetime.now() - datetime.timedelta(days=180)).isoformat()
            logger.info(f"{six_months_ago} 이전의 오래된 통계 로그를 삭제합니다...")
            conn = sqlite3.connect(LOG_DB_FILE, check_same_thread=False)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM statistics_log WHERE timestamp < ?", (six_months_ago,))
            deleted_count = cursor.rowcount
            conn.commit()
            conn.close()
            logger.info(f"오래된 통계 로그 {deleted_count}개를 삭제했습니다.")
        except Exception as e:
            logger.error(f"로그 정리 스레드에서 오류 발생: {e}")

# ==============================================================================
# 6. Flask API 엔드포인트
# ==============================================================================

@app.route("/", methods=["GET"])
@limiter.exempt
def health_check():
    return jsonify({"status": "healthy", "timestamp": datetime.datetime.now().isoformat()})

@app.route("/update_from_github", methods=['POST'])
@limiter.exempt
def update_from_github():
    if not GITHUB_WEBHOOK_SECRET:
        logger.error("업데이트 엔드포인트가 호출되었으나 시크릿 키가 설정되지 않았습니다.")
        return jsonify({"error": "Update endpoint is not configured."}), 501
    signature_header = request.headers.get('X-Hub-Signature-256')
    if not signature_header:
        return jsonify({"error": "Request missing X-Hub-Signature-256 header."}), 401
    hash_object = hmac.new(GITHUB_WEBHOOK_SECRET.encode('utf-8'), msg=request.data, digestmod=hashlib.sha256)
    expected_signature = "sha256=" + hash_object.hexdigest()
    if not hmac.compare_digest(expected_signature, signature_header):
        logger.warning(f"잘못된 서명으로 업데이트 요청 시도. IP: {request.remote_addr}")
        return jsonify({"error": "Invalid signature."}), 403
    if request.json.get('ref') == 'refs/heads/main':
        try:
            project_dir = "/var/www/New_Security119"
            logger.info("유효한 Webhook 수신. Git pull을 시작합니다...")
            pull_result = subprocess.run(
                ["git", "pull"], cwd=project_dir, capture_output=True, text=True, check=True
            )
            logger.info(f"Git pull 성공. 출력:\n{pull_result.stdout}")
            return jsonify({"status": "success", "message": "Code updated successfully. Please restart the services manually."}), 200
        except subprocess.CalledProcessError as e:
            logger.error(f"Git pull 실패. 반환 코드: {e.returncode}\nStderr: {e.stderr}\nStdout: {e.stdout}")
            return jsonify({"error": "Git pull failed.", "details": e.stderr}), 500
        except Exception as e:
            logger.error(f"업데이트 중 예외 발생: {e}")
            return jsonify({"error": "An unexpected server error occurred."}), 500
    return jsonify({"status": "ignored", "message": "Push was not to the main branch."}), 200

@app.route("/analyze", methods=['POST'])
@limiter.limit("10 per minute")
def analyze_email_endpoint():
    eml_content = request.get_data(as_text=True)
    if not eml_content:
        return jsonify({"error": "요청 본문에 EML 내용이 없습니다."}), 400

    task_id = f"task_{hashlib.sha1(os.urandom(24)).hexdigest()[:12]}"
    with tasks_lock:
        tasks[task_id] = {'status': 'queued'}
    
    thread = threading.Thread(target=process_analysis_in_background, args=(task_id, eml_content))
    thread.daemon = True
    thread.start()
    
    logger.info(f"새 비동기 분석 작업 생성: {task_id}")
    return jsonify({"task_id": task_id, "status": "queued", "message": "분석 작업이 시작되었습니다. 잠시 후 /result/<task_id>로 결과를 확인하세요."}), 202

@app.route("/result/<task_id>", methods=['GET'])
@limiter.limit("10 per minute")
def get_result_endpoint(task_id: str):
    with tasks_lock:
        task = tasks.get(task_id)

    if not task:
        return jsonify({"error": "잘못된 작업 ID이거나 작업이 만료되었습니다."}), 404

    status = task.get('status')
    if status == 'completed':
        result = task.get('result', {})
        is_verified = 0
        if result.get('cache_key'):
            cache_key = result['cache_key']
            cached_row = get_cached_row(cache_key)
            if cached_row and cached_row['manual_classification']:
                is_verified = 1
                result['classification'] = cached_row['manual_classification']
                result['gpt_analysis'] = f"관리자가 '{cached_row['manual_classification']}'(으)로 분류 완료한 내용입니다."

        result_with_verification = result.copy()
        result_with_verification['is_verified'] = is_verified
        
        return jsonify({"task_id": task_id, "status": status, "result": result_with_verification})
    elif status == 'failed':
         return jsonify({"task_id": task_id, "status": status, "result": task.get('result')}), 500
    else:
        return jsonify({"task_id": task_id, "status": status})

@app.route("/manual_classify", methods=['POST'])
@limiter.limit("5 per minute")
def manual_classify_endpoint():
    payload = request.get_json()
    if not payload or 'cache_key' not in payload or 'new_classification' not in payload:
        return jsonify({"error": "요청 본문에 'cache_key'와 'new_classification'을 포함해야 합니다."}), 400

    cache_key = payload['cache_key']
    new_classification = payload['new_classification']

    try:
        conn = sqlite3.connect(DB_FILE, check_same_thread=False)
        cursor = conn.cursor()
        
        cursor.execute("SELECT 1 FROM analysis_cache WHERE cache_key = ?", (cache_key,))
        if cursor.fetchone() is None:
            conn.close()
            return jsonify({"error": "해당 cache_key를 가진 레코드를 찾을 수 없습니다."}), 404

        cursor.execute(
            "UPDATE analysis_cache SET manual_classification = ? WHERE cache_key = ?",
            (new_classification, cache_key)
        )
        conn.commit()
        conn.close()
        
        update_log_with_manual_result(cache_key, new_classification)

        logger.info(f"수동 분류 완료: Key '{cache_key[:10]}...'의 분류를 '{new_classification}'(으)로 업데이트했습니다.")
        return jsonify({"status": "success", "message": f"분류가 '{new_classification}'(으)로 업데이트되었습니다."})

    except Exception as e:
        logger.error(f"수동 분류 중 오류 발생: {e}", exc_info=True)
        return jsonify({"error": f"처리 중 오류 발생: {e}"}), 500

# ==============================================================================
# 7. 관리자 페이지 엔드포인트
# ==============================================================================

@app.route("/admin")
def admin_page():
    return send_from_directory('templates', 'admin.html')

@app.route("/admin/api/logs")
def get_admin_logs():
    try:
        conn = sqlite3.connect(LOG_DB_FILE, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM statistics_log ORDER BY timestamp DESC")
        rows = cursor.fetchall()
        conn.close()
        return jsonify([dict(row) for row in rows])
    except Exception as e:
        logger.error(f"관리자 로그 조회 중 오류: {e}")
        return jsonify({"error": "로그 데이터를 불러오는 중 오류가 발생했습니다."}), 500

@app.route("/admin/api/download_csv")
def download_csv():
    try:
        conn = sqlite3.connect(DB_FILE, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM analysis_cache ORDER BY created_at DESC")
        rows = cursor.fetchall()
        conn.close()

        output = io.StringIO()
        writer = csv.writer(output)
        
        writer.writerow(['Cache Key', '발신자', '제목', 'AI 자동 분류', '관리자 수동 분류', '분석 시간', '상세 분석 결과(JSON)'])
        
        for row in rows:
            analysis_data = json.loads(row['original_analysis_json'])
            ai_classification = analysis_data.get('classification', 'N/A')
            writer.writerow([
                row['cache_key'], 
                row['sender'],
                row['subject'],
                ai_classification,
                row['manual_classification'] or '',
                row['created_at'], 
                row['original_analysis_json']
            ])
        
        output.seek(0)
        return Response(
            output,
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment;filename=analysis_cache_{datetime.datetime.now().strftime('%Y%m%d')}.csv"}
        )
    except Exception as e:
        logger.error(f"CSV 다운로드 생성 중 오류: {e}")
        return jsonify({"error": "CSV 파일 생성 중 오류가 발생했습니다."}), 500

@app.route("/admin/api/download_log_csv")
def download_log_csv():
    try:
        conn = sqlite3.connect(LOG_DB_FILE, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM statistics_log ORDER BY timestamp DESC")
        rows = cursor.fetchall()
        conn.close()

        output = io.StringIO()
        writer = csv.writer(output)
        
        if rows:
            writer.writerow(rows[0].keys())
        
        for row in rows:
            writer.writerow(row)
        
        output.seek(0)
        return Response(
            output,
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment;filename=statistics_log_{datetime.datetime.now().strftime('%Y%m%d')}.csv"}
        )
    except Exception as e:
        logger.error(f"통계 로그 CSV 다운로드 생성 중 오류: {e}")
        return jsonify({"error": "통계 로그 CSV 파일 생성 중 오류가 발생했습니다."}), 500

@app.route("/admin/api/whitelist", methods=['GET', 'POST'])
def manage_whitelist():
    global g_whitelisted_domains
    if request.method == 'GET':
        return jsonify({"whitelist": sorted(list(g_whitelisted_domains))})
    
    if request.method == 'POST':
        payload = request.get_json()
        if 'whitelist' not in payload or not isinstance(payload['whitelist'], list):
            return jsonify({"error": "'whitelist' 필드가 리스트 형태로 필요합니다."}), 400
        
        new_domains = {d.strip().lower() for d in payload['whitelist'] if d.strip()}
        g_whitelisted_domains = new_domains
        
        try:
            if not ENV_FILE:
                logger.warning(".env 파일을 찾을 수 없어 화이트리스트를 파일에 저장할 수 없습니다. (메모리에서만 적용됨)")
                return jsonify({"status": "success", "message": "화이트리스트가 메모리에서 업데이트되었지만, .env 파일은 찾을 수 없어 저장되지 않았습니다."})

            set_key(ENV_FILE, "WHITELIST_DOMAINS_LIST", ",".join(sorted(list(new_domains))))
            logger.info(f".env 파일의 WHITELIST_DOMAINS_LIST가 업데이트되었습니다.")
            return jsonify({"status": "success", "message": f"화이트리스트가 성공적으로 업데이트되었습니다. ({len(new_domains)}개)"})
        except Exception as e:
            logger.error(f".env 파일 업데이트 중 오류 발생: {e}")
            return jsonify({"error": f".env 파일 저장 중 오류 발생: {e}"}), 500

# ==============================================================================
# 8. 서버 실행
# ==============================================================================

init_db()
init_log_db()

cleanup_thread = threading.Thread(target=cleanup_old_tasks, daemon=True)
cleanup_thread.start()
logger.info("오래된 작업 자동 정리 스레드가 시작되었습니다.")

cleanup_log_thread = threading.Thread(target=cleanup_old_logs, daemon=True)
cleanup_log_thread.start()
logger.info("오래된 로그 자동 정리 스레드가 시작되었습니다.")


if __name__ == "__main__":
    logger.info("Flask 개발 서버를 시작합니다. https://127.0.0.1:8000")
    app.run(host="0.0.0.0", port=8000, debug=False, ssl_context='adhoc')
