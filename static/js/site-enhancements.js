(() => {
    const translations = {
        'Đang Bảo Trì': 'Under Maintenance',
        'Hệ thống đang được bảo trì. Vui lòng quay lại sau.': 'The system is under maintenance. Please come back later.',
        'Trạng thái hệ thống': 'System Status',
        'Đang hoạt động': 'Operational',
        'Có cảnh báo': 'Degraded',
        'Người dùng': 'Users',
        'Quản lý Key': 'Key Management',
        'Đăng xuất': 'Log out',
        'Thông báo': 'Announcement',
        'Lưu': 'Save',
        'Hủy': 'Cancel',
        'Đang xử lý...': 'Processing...'
    };
    const reverseTranslations = Object.fromEntries(Object.entries(translations).map(([vi, en]) => [en, vi]));

    function translatePage(language) {
        document.documentElement.lang = language === 'en' ? 'en' : 'vi';
        document.querySelectorAll('[data-i18n]').forEach(element => {
            const source = element.dataset.i18n;
            element.textContent = language === 'en' ? translations[source] || source : source;
        });
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        const nodes = [];
        while (walker.nextNode()) nodes.push(walker.currentNode);
        nodes.forEach(node => {
            const source = node.nodeValue.trim();
            const translated = language === 'en' ? translations[source] : reverseTranslations[source];
            if (translated) node.nodeValue = node.nodeValue.replace(source, translated);
        });
        localStorage.setItem('site-language', language);
    }

    function addLanguagePicker() {
        const picker = document.createElement('select');
        picker.setAttribute('aria-label', 'Language');
        picker.innerHTML = '<option value="vi">VI</option><option value="en">EN</option>';
        picker.value = localStorage.getItem('site-language') || 'vi';
        Object.assign(picker.style, { position: 'fixed', right: '16px', bottom: '16px', zIndex: '10000', padding: '7px 9px', borderRadius: '7px', background: '#111827', color: '#fff', border: '1px solid #475569' });
        picker.addEventListener('change', () => translatePage(picker.value));
        document.body.appendChild(picker);
        if (picker.value === 'en') translatePage('en');
    }

    function addLoadingState() {
        document.addEventListener('click', event => {
            const button = event.target.closest('button.btn-primary, button[data-loading]');
            if (!button || button.disabled || button.classList.contains('close-btn')) return;
            const original = button.innerHTML;
            button.disabled = true;
            button.innerHTML = '<span aria-hidden="true">&#8987;</span> Đang xử lý...';
            window.setTimeout(() => {
                button.disabled = false;
                button.innerHTML = original;
            }, 15000);
        });
    }

    function registerPwa() {
        if ('serviceWorker' in navigator) navigator.serviceWorker.register('/static/service-worker.js').catch(() => {});
    }

    function protectRequests() {
        const originalFetch = window.fetch;
        window.fetch = (input, init = {}) => {
            const method = (init.method || 'GET').toUpperCase();
            if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
                const csrf = document.cookie.split('; ').find(item => item.startsWith('csrf_token='));
                const headers = new Headers(init.headers || {});
                if (csrf) headers.set('X-CSRF-Token', decodeURIComponent(csrf.split('=').slice(1).join('=')));
                init = {...init, headers };
            }
            return originalFetch(input, init);
        };
    }

    protectRequests();

    document.addEventListener('DOMContentLoaded', () => {
        addLanguagePicker();
        addLoadingState();
        registerPwa();
    });
})();