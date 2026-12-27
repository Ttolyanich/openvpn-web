const BASE_PATH = window.location.pathname.startsWith('/openvpn') ? '/openvpn' : '';

function getCsrfToken() {
    return document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
}

function authHeaders(extra = {}) {
    return Object.assign({ 'X-CSRF-Token': getCsrfToken() }, extra);
}

function escapeHtml(val) {
    return String(val ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

let allClients = [];
let clientToRevoke = null;
let selectedPlatform = 'windows';
let currentPage = 1;
let pageSize = 25;
let filteredClientsList = [];

// Вспомогательная функция для проверки авторизации (401)
function checkAuthResponse(response) {
    if (response.status === 401) {
        window.location.href = `${BASE_PATH}/login`;
        return false;
    }
    return true;
}

// Загрузка настроек ноды для KPI
async function loadNodeSettings() {
    try {
        const response = await fetch(`${BASE_PATH}/api/settings?_=${new Date().getTime()}`);
        if (!checkAuthResponse(response)) return;
        const settings = await response.json();
        
        const nextIpEl = document.getElementById('kpiNextIp');
        if (nextIpEl) nextIpEl.innerText = settings.next_free_ip || 'Пул заполнен';

        const customIpInput = document.getElementById('customIpInput');
        if (customIpInput && !customIpInput.value && settings.next_free_ip) {
            customIpInput.placeholder = `По умолчанию: ${settings.next_free_ip}`;
        }
    } catch (e) {
        console.error("Ошибка загрузки настроек ноды:", e);
    }
}

let selectedDevNodeMode = 'common';

// Переключение платформы при выпуске конфига
function setPlatform(platform) {
    selectedPlatform = platform;
    const winBtn = document.getElementById('platformWinBtn');
    const linuxBtn = document.getElementById('platformLinuxBtn');
    
    if (platform === 'windows') {
        winBtn.classList.add('active');
        linuxBtn.classList.remove('active');
    } else {
        linuxBtn.classList.add('active');
        winBtn.classList.remove('active');
    }
    updateDevNodeHint();
}

// Переключение режима изоляции адаптера Wintun (Тумблер)
function setDevNodeMode(mode) {
    selectedDevNodeMode = mode;
    document.querySelectorAll('#devNodeModeSwitch .segment-btn').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.mode === mode);
    });
    const customWrapper = document.getElementById('customDevNodeWrapper');
    if (customWrapper) {
        customWrapper.classList.toggle('hidden', mode !== 'custom');
    }
    updateDevNodeHint();
}

function updateDevNodeHint() {
    const hintEl = document.getElementById('devNodeHint');
    if (!hintEl) return;
    const devName = window.DEV_NODE_NAME || 'VPN-ADAPTER';
    if (selectedPlatform === 'linux') {
        hintEl.innerText = 'Для Linux / macOS директива dev-node и драйвер Wintun не используются (нативный tun).';
        return;
    }
    if (selectedDevNodeMode === 'common') {
        hintEl.innerText = `Всем клиентам Windows назначается общий адаптер "${devName}" (изоляция без конфликтов).`;
    } else if (selectedDevNodeMode === 'custom') {
        hintEl.innerText = 'Будет использовано указанное вами пользовательское имя dev-node.';
    } else {
        hintEl.innerText = 'Директива dev-node не будет добавлена в .ovpn файл (стандартный TAP/TUN).';
    }
}

// Переключение расширенных сетевых опций
function toggleAdvancedOptions() {
    const sec = document.getElementById('advancedOptionsSection');
    const btn = document.getElementById('advOptionsBtn');
    if (sec.classList.contains('hidden')) {
        sec.classList.remove('hidden');
        btn.innerText = '− Скрыть параметры сети';
    } else {
        sec.classList.add('hidden');
        btn.innerText = '+ Дополнительные параметры сети';
    }
}

// Загрузка логов аудита действий
async function loadAuditLogs() {
    try {
        const response = await fetch(`${BASE_PATH}/api/audit?_=${new Date().getTime()}`);
        if (!checkAuthResponse(response)) return;
        
        const logs = await response.json();
        renderAuditLogs(logs);
    } catch (error) {
        console.error("Ошибка загрузки журнала аудита:", error);
    }
}

// Отрисовка таблицы логов аудита
function renderAuditLogs(logs) {
    const tbody = document.getElementById('auditTableBody');
    if (!tbody) return;
    tbody.innerHTML = '';

    if (logs.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" class="table-empty-msg">Журнал пуст</td></tr>`;
        return;
    }

    logs.forEach(log => {
        const actionStr = String(log.action || '');
        let actionCls = 'log-action info';
        if (actionStr.includes('FAIL')) {
            actionCls = 'log-action fail';
        } else if (actionStr.includes('CREATE') || actionStr.includes('REBUILD')) {
            actionCls = 'log-action success';
        } else if (actionStr.includes('REVOKE')) {
            actionCls = 'log-action revoke';
        }

        const row = document.createElement('tr');
        row.innerHTML = `
            <td class="cell-primary cell-date" data-label="Время">${escapeHtml(log.timestamp)}</td>
            <td class="cell-mono-strong" data-label="Оператор">${escapeHtml(log.username)}</td>
            <td data-label="Действие"><span class="${actionCls}">${escapeHtml(actionStr)}</span></td>
            <td class="cell-details" data-label="Детали">${escapeHtml(log.details || '')}</td>
        `;
        tbody.appendChild(row);
    });
}

// Проверка статуса службы OpenVPN
async function checkServiceStatus() {
    const indicator = document.getElementById('serviceIndicator');
    if (!indicator) return;
    try {
        const response = await fetch(`${BASE_PATH}/api/service/status?_=${new Date().getTime()}`);
        if (!checkAuthResponse(response)) return;
        
        const data = await response.json();
        if (data.status === 'active') {
            indicator.className = 'service-status-badge status-active';
            indicator.innerText = 'OpenVPN активен';
        } else {
            indicator.className = 'service-status-badge status-failed';
            indicator.innerText = 'OpenVPN остановлен';
        }
    } catch {
        indicator.className = 'service-status-badge status-failed';
        indicator.innerText = 'Ошибка службы';
    }
}

// Перезапуск службы OpenVPN
async function restartService() {
    if (!confirm('Вы уверены, что хотите перезапустить службу OpenVPN? Это временно прервет связь у всех клиентов!')) return;
    
    const btn = document.getElementById('serviceRestartBtn');
    const indicator = document.getElementById('serviceIndicator');
    btn.classList.add('spinning');
    indicator.className = 'service-status-badge status-loading';
    indicator.innerText = 'Перезапуск...';

    try {
        const response = await fetch(`${BASE_PATH}/api/service/restart`, { method: 'POST', headers: authHeaders() });
        if (!checkAuthResponse(response)) return;
        
        if (response.ok) {
            setTimeout(async () => {
                await checkServiceStatus();
                btn.classList.remove('spinning');
                loadAuditLogs();
            }, 2000);
        } else {
            alert('Не удалось перезапустить службу OpenVPN');
            btn.classList.remove('spinning');
            checkServiceStatus();
        }
    } catch {
        alert('Ошибка связи с сервером');
        btn.classList.remove('spinning');
        checkServiceStatus();
    }
}

// Загрузка списка клиентов
async function loadClients() {
    try {
        const response = await fetch(`${BASE_PATH}/api/clients?_=${new Date().getTime()}`);
        if (!checkAuthResponse(response)) return;
        
        allClients = await response.json();
        updateKpiMetrics();
        filterClients();
    } catch (error) {
        console.error("Ошибка загрузки данных:", error);
    }
}

// Обновление верхних метрик
function updateKpiMetrics() {
    const activeClients = allClients.filter(c => c.status === 'Active');
    const onlineClients = allClients.filter(c => c.online);

    const onlineEl = document.getElementById('kpiOnlineClients');
    if (onlineEl) {
        onlineEl.innerText = `${onlineClients.length} / ${activeClients.length}`;
    }

    const counterBadge = document.getElementById('clientCounterBadge');
    if (counterBadge) {
        counterBadge.innerText = `${activeClients.length} активных`;
    }
}

// Форматирование времени активности
function formatLastSeen(val) {
    if (!val) return `<span class="muted-italic">Не подключался</span>`;
    if (val === 'online') {
        return `<span class="status-badge active">Онлайн</span>`;
    }
    return `<span class="cell-date">${escapeHtml(val)}</span>`;
}

// Отрисовка таблицы клиентов с учетом пагинации
function renderClients(clients) {
    const tbody = document.getElementById('clientsTableBody');
    tbody.innerHTML = '';

    filteredClientsList = clients;

    // Расчет пагинации
    const totalRecords = clients.length;
    let totalPages = pageSize === 'all' ? 1 : Math.ceil(totalRecords / pageSize);
    if (totalPages === 0) totalPages = 1;

    if (currentPage > totalPages) currentPage = totalPages;
    if (currentPage < 1) currentPage = 1;

    let displayList = [];
    if (pageSize === 'all') {
        displayList = clients;
    } else {
        const startIdx = (currentPage - 1) * pageSize;
        const endIdx = startIdx + pageSize;
        displayList = clients.slice(startIdx, endIdx);
    }

    // Обновление индикаторов пагинации
    const pageInfo = document.getElementById('paginationInfo');
    if (pageInfo) {
        const start = totalRecords === 0 ? 0 : (pageSize === 'all' ? 1 : (currentPage - 1) * pageSize + 1);
        const end = pageSize === 'all' ? totalRecords : Math.min(currentPage * pageSize, totalRecords);
        pageInfo.innerText = `Показано ${start}–${end} из ${totalRecords} записей`;
    }

    const pageIndicator = document.getElementById('currentPageIndicator');
    if (pageIndicator) pageIndicator.innerText = `${currentPage} / ${totalPages}`;

    const prevBtn = document.getElementById('prevPageBtn');
    const nextBtn = document.getElementById('nextPageBtn');
    if (prevBtn) prevBtn.disabled = (currentPage <= 1);
    if (nextBtn) nextBtn.disabled = (currentPage >= totalPages);

    if (displayList.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" class="table-empty-msg">Клиенты не найдены</td></tr>`;
        return;
    }

    displayList.forEach(client => {
        let statusBadge = '';
        if (client.status === 'Active') {
            statusBadge = client.online 
                ? formatLastSeen('online')
                : `<span class="status-badge offline">Офлайн</span>`;
        } else {
            statusBadge = `<span class="status-badge revoked">Отозван</span>`;
        }

        const clientName = String(client.name || '');
        const isActive = client.status === 'Active';
        const isWin = client.platform === 'windows';
        const isLockedForOperator = Boolean(client.protected) && window.USER_ROLE !== 'admin';

        const platformBadge = isWin
            ? `<span class="platform-tag win">Windows</span>`
            : `<span class="platform-tag linux">Linux / macOS</span>`;

        const ipBadge = client.ip && client.ip !== 'Dynamic'
            ? `<span class="cell-ip">${escapeHtml(client.ip)}</span>`
            : `<span class="muted-italic">Динамический</span>`;

        const row = document.createElement('tr');
        row.className = client.online ? 'client-row-interactive client-row-online' : 'client-row-interactive';
        row.title = isLockedForOperator
            ? 'Защищенный инфраструктурный узел (изменение доступно только администратору)'
            : 'Нажмите, чтобы открыть подробную карточку конфигурации';
        row.onclick = (e) => {
            if (e.target.closest('a, button') || isLockedForOperator) return;
            openDetailModal(clientName);
        };

        row.innerHTML = `
            <td class="cell-primary cell-mono-strong" data-label="Клиент">${escapeHtml(clientName)}</td>
            <td data-label="Платформа">${platformBadge}</td>
            <td data-label="IP-адрес">${ipBadge}</td>
            <td class="cell-muted" data-label="Выпустил">${escapeHtml(client.created_by || 'system')}</td>
            <td class="cell-date" data-label="Создан">${escapeHtml(client.created_at || 'Нет данных')}</td>
            <td data-label="Статус">${statusBadge}</td>
            <td class="cell-actions text-right" data-label="Действия"></td>
        `;

        const tdActions = row.querySelector('.cell-actions');
        if (isActive && !isLockedForOperator) {
            const grp = document.createElement('div');
            grp.className = 'actions-group';

            const dlLink = document.createElement('a');
            dlLink.href = `${BASE_PATH}/api/clients/download/${encodeURIComponent(clientName)}`;
            dlLink.className = 'btn-action-download';
            dlLink.title = 'Скачать готовый .ovpn файл';
            dlLink.textContent = 'Скачать';
            grp.appendChild(dlLink);

            const revBtn = document.createElement('button');
            revBtn.type = 'button';
            revBtn.className = 'btn-action-revoke';
            revBtn.title = 'Отозвать сертификат';
            revBtn.textContent = 'Отозвать';
            revBtn.addEventListener('click', () => openRevokeModal(clientName));
            grp.appendChild(revBtn);

            tdActions.appendChild(grp);
        } else if (isLockedForOperator) {
            const lockedSpan = document.createElement('span');
            lockedSpan.className = 'muted-italic';
            lockedSpan.textContent = 'Защищенный узел';
            tdActions.appendChild(lockedSpan);
        } else {
            const revSpan = document.createElement('span');
            revSpan.className = 'muted-italic';
            revSpan.textContent = 'Отозван';
            tdActions.appendChild(revSpan);
        }

        tbody.appendChild(row);
    });
}

// Изменение размера страницы пагинации
function changePageSize(val) {
    pageSize = (val === 'all') ? 'all' : parseInt(val);
    currentPage = 1;
    filterClients();
}

function prevPage() {
    if (currentPage > 1) {
        currentPage--;
        renderClients(filteredClientsList);
    }
}

function nextPage() {
    const totalPages = pageSize === 'all' ? 1 : Math.ceil(filteredClientsList.length / pageSize);
    if (currentPage < totalPages) {
        currentPage++;
        renderClients(filteredClientsList);
    }
}

// Поиск и фильтрация
function filterClients() {
    const query = document.getElementById('searchInput').value.toLowerCase().trim();
    const hideRevoked = document.getElementById('hideRevokedCheck').checked;

    const filtered = allClients.filter(client => {
        const matchesQuery = client.name.toLowerCase().includes(query) ||
                             (client.ip && client.ip.toLowerCase().includes(query)) ||
                             (client.created_by && client.created_by.toLowerCase().includes(query));
        const matchesStatus = hideRevoked ? (client.status === 'Active') : true;
        return matchesQuery && matchesStatus;
    });

    renderClients(filtered);
}

let currentDetailClient = null;

// Открытие подробной модальной карточки клиента
function openDetailModal(name) {
    const client = allClients.find(c => c.name === name);
    if (!client) return;
    currentDetailClient = client;

    const devDefault = window.DEV_NODE_NAME || 'VPN-ADAPTER';

    document.getElementById('detailClientName').innerText = client.name;
    
    // Заполняем поля редактирования
    const platformSelect = document.getElementById('detailPlatformSelect');
    if (platformSelect) {
        platformSelect.value = client.platform || 'windows';
    }
    
    const devNodeInput = document.getElementById('detailDevNodeInput');
    if (devNodeInput) {
        devNodeInput.value = (client.dev_node && client.dev_node !== '—') ? client.dev_node : devDefault;
    }
    
    const ipInput = document.getElementById('detailIpInput');
    if (ipInput) {
        ipInput.value = (client.ip && client.ip !== 'Dynamic') ? client.ip : '';
    }

    document.getElementById('detailCreatedBy').innerText = client.created_by || 'system';
    document.getElementById('detailCreatedAt').innerText = client.created_at || 'Нет данных';
    document.getElementById('detailLastSeen').innerHTML = formatLastSeen(client.last_seen);
    
    const badgeContainer = document.getElementById('detailStatusBadge');
    badgeContainer.innerHTML = client.status === 'Active'
        ? `<span class="service-status-badge status-active">Активен</span>`
        : `<span class="service-status-badge status-failed">Отозван</span>`;

    const downloadBtn = document.getElementById('detailDownloadBtn');
    downloadBtn.href = `${BASE_PATH}/api/clients/download/${encodeURIComponent(client.name)}`;

    const msgEl = document.getElementById('detailActionMsg');
    if (msgEl) {
        msgEl.style.display = 'none';
        msgEl.innerText = '';
    }

    const ipValMsg = document.getElementById('detailIpValidationMsg');
    if (ipValMsg) {
        ipValMsg.style.display = 'none';
        ipValMsg.innerText = '';
    }
    if (ipInput) ipInput.style.borderColor = '';

    document.getElementById('clientDetailModal').classList.remove('hidden');
}

function closeDetailModal() {
    document.getElementById('clientDetailModal').classList.add('hidden');
    currentDetailClient = null;
}

// Сохранение отредактированных параметров и пересборка .ovpn
async function saveAndRebuildClient() {
    if (!currentDetailClient) return;
    const name = currentDetailClient.name;
    const saveBtn = document.getElementById('detailSaveBtn');
    const msgEl = document.getElementById('detailActionMsg');
    
    const platform = document.getElementById('detailPlatformSelect').value;
    const devNode = document.getElementById('detailDevNodeInput').value.trim();
    const ip = document.getElementById('detailIpInput').value.trim();

    const ipWarning = checkIpConflict(ip, name);
    if (ipWarning) {
        msgEl.style.display = 'block';
        msgEl.style.color = '#ef4444';
        msgEl.innerText = ipWarning;
        return;
    }

    saveBtn.disabled = true;
    msgEl.style.display = 'block';
    msgEl.style.color = 'var(--text-muted)';
    msgEl.innerText = 'Обновление параметров и пересборка .ovpn...';

    const payload = {
        name: name,
        platform: platform,
        dev_node: devNode
    };
    if (window.USER_ROLE === 'admin') {
        payload.ip = ip;
    }

    try {
        const response = await fetch(`${BASE_PATH}/api/clients/update`, {
            method: 'POST',
            headers: authHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify(payload)
        });

        if (!checkAuthResponse(response)) return;
        const res = await response.json();

        if (response.ok) {
            msgEl.style.color = '#10b981';
            msgEl.innerText = 'Конфигурация успешно обновлена и готова к скачиванию!';
            currentDetailClient.platform = res.platform;
            currentDetailClient.dev_node = res.dev_node;
            currentDetailClient.ip = res.ip;
            loadClients();
            loadAuditLogs();
        } else {
            msgEl.style.color = '#ef4444';
            msgEl.innerText = `Ошибка: ${res.error}`;
        }
    } catch {
        msgEl.style.color = '#ef4444';
        msgEl.innerText = 'Ошибка соединения с сервером.';
    } finally {
        saveBtn.disabled = false;
    }
}

// Массовое обновление всех старых конфигураций до Wintun dev-node
async function rebuildAllClients() {
    const devName = window.DEV_NODE_NAME || 'VPN-ADAPTER';
    if (!confirm(`Обновить все клиентские .ovpn файлы на сервере?\nКаждый Windows-клиент получит директивы "windows-driver wintun" и dev-node "${devName}".`)) {
        return;
    }

    try {
        const response = await fetch(`${BASE_PATH}/api/clients/rebuild-all`, {
            method: 'POST',
            headers: authHeaders({ 'Content-Type': 'application/json' })
        });

        if (!checkAuthResponse(response)) return;
        const res = await response.json();

        if (response.ok) {
            alert(`Успешно обновлено ${res.count} конфигураций клиентов. Теперь все они содержат адаптер ${res.dev_node}.`);
            loadClients();
            loadAuditLogs();
        } else {
            alert(`Ошибка обновления: ${res.error}`);
        }
    } catch {
        alert('Ошибка связи с сервером при массовом обновлении.');
    }
}

// Создание нового клиента
async function createClient() {
    const input = document.getElementById('clientNameInput');
    const name = input.value.trim();
    const msg = document.getElementById('actionMessage');
    const submitBtn = document.getElementById('createClientBtn');
    
    if (!name) {
        msg.style.color = "#ef4444";
        msg.innerText = "Укажите имя клиента (CN)";
        return;
    }

    const customIpInput = document.getElementById('customIpInput');
    const customIp = customIpInput ? customIpInput.value.trim() : '';

    const ipWarning = checkIpConflict(customIp);
    if (ipWarning) {
        msg.style.display = "block";
        msg.style.color = "#ef4444";
        msg.innerText = ipWarning;
        return;
    }

    msg.style.color = "var(--text-muted)";
    msg.style.display = "block";
    msg.innerText = "Генерация сертификата и сборка конфигурации на сервере...";
    submitBtn.disabled = true;

    try {
        const response = await fetch(`${BASE_PATH}/api/clients`, {
            method: 'POST',
            headers: authHeaders({ 'Content-Type': 'application/json', 'Accept': 'application/json' }),
            body: JSON.stringify({ 
                name: name,
                platform: selectedPlatform,
                ip: window.USER_ROLE === 'admin' ? customIp : ''
            })
        });
        
        if (!checkAuthResponse(response)) return;
        const result = await response.json();
        
        if (response.ok) {
            msg.style.color = "#10b981";
            msg.innerText = `Конфигурация ${result.client} (${result.platform}, Wintun: ${result.dev_node || 'VPN-ADAPTER'}) успешно выпущена.`;
            input.value = '';
            if (customIpInput) customIpInput.value = '';
            loadClients();
            loadNodeSettings();
            loadAuditLogs();
        } else {
            msg.style.color = "#ef4444";
            msg.innerText = `Ошибка: ${result.error}`;
        }
    } catch (err) {
        msg.style.color = "#ef4444";
        msg.innerText = "Ошибка соединения с сервером.";
    } finally {
        submitBtn.disabled = false;
    }
}

// Модальное окно отзыва
function openRevokeModal(name) {
    if (!name || name === 'undefined') return;
    clientToRevoke = name;
    document.getElementById('modalClientName').innerText = name;
    document.getElementById('confirmModal').classList.remove('hidden');
}

function closeModal() {
    document.getElementById('confirmModal').classList.add('hidden');
    clientToRevoke = null;
}

// Подтверждение отзыва
document.getElementById('modalConfirmBtn').onclick = async function() {
    if (!clientToRevoke) return;
    const nameToSend = clientToRevoke;
    closeModal();
    closeDetailModal();
    
    try {
        const response = await fetch(`${BASE_PATH}/api/clients/revoke`, {
            method: 'POST',
            headers: authHeaders({ 'Content-Type': 'application/json', 'Accept': 'application/json' }),
            body: JSON.stringify({ name: nameToSend })
        });
        
        if (!checkAuthResponse(response)) return;
        
        if (response.ok) {
            loadClients();
            loadNodeSettings();
            loadAuditLogs();
        } else {
            const res = await response.json();
            alert("Ошибка при отзыве: " + (res.error || 'Неизвестный сбой'));
        }
    } catch (err) {
        alert("Ошибка связи с сервером.");
    }
};

// Выход из системы
async function handleLogout() {
    try {
        const response = await fetch(`${BASE_PATH}/logout`, { method: 'POST', headers: authHeaders() });
        if (response.ok) {
            window.location.href = `${BASE_PATH}/login`;
        }
    } catch {
        alert('Ошибка связи при выходе');
    }
}

// Управление мобильным сайдбаром (Off-canvas Drawer)
function toggleMobileSidebar(open) {
    const sidebar = document.getElementById('sidebarNav') || document.querySelector('.sidebar');
    const backdrop = document.getElementById('mobileBackdrop');
    if (!sidebar) return;
    if (open) {
        sidebar.classList.add('open');
        if (backdrop) backdrop.classList.add('open');
        document.body.style.overflow = 'hidden';
    } else {
        sidebar.classList.remove('open');
        if (backdrop) backdrop.classList.remove('open');
        document.body.style.overflow = '';
    }
}
window.toggleMobileSidebar = toggleMobileSidebar;

// Переключение вкладок навигации (Sidebar "шторка")
let currentTab = 'clients';

function switchNavTab(tabName) {
    currentTab = tabName;
    toggleMobileSidebar(false); // Автозакрытие шторки на мобильных при смене вкладки

    // Кнопки боковой панели
    const navClientsBtn = document.getElementById('navClientsBtn');
    const navAuditBtn = document.getElementById('navAuditBtn');
    const navServerConfigBtn = document.getElementById('navServerConfigBtn');
    const navUsersBtn = document.getElementById('navUsersBtn');

    if (navClientsBtn) navClientsBtn.classList.toggle('active', tabName === 'clients');
    if (navAuditBtn) navAuditBtn.classList.toggle('active', tabName === 'audit');
    if (navServerConfigBtn) navServerConfigBtn.classList.toggle('active', tabName === 'server-config');
    if (navUsersBtn) navUsersBtn.classList.toggle('active', tabName === 'users');

    // Секции контента
    const clientsSec = document.getElementById('tabSectionClients');
    const auditSec = document.getElementById('tabSectionAudit');
    const serverConfigSec = document.getElementById('tabSectionServerConfig');
    const usersSec = document.getElementById('tabSectionUsers');

    if (clientsSec) clientsSec.classList.toggle('hidden', tabName !== 'clients');
    if (auditSec) auditSec.classList.toggle('hidden', tabName !== 'audit');
    if (serverConfigSec) serverConfigSec.classList.toggle('hidden', tabName !== 'server-config');
    if (usersSec) usersSec.classList.toggle('hidden', tabName !== 'users');

    // Загрузка соответствующих данных
    if (tabName === 'clients') {
        loadClients();
    } else if (tabName === 'audit') {
        loadAuditLogs();
    } else if (tabName === 'server-config') {
        loadServerConfigForm();
    } else if (tabName === 'users') {
        loadUsersTable();
    }
}

// Для обратной совместимости
function switchTab(tabName) {
    switchNavTab(tabName === 'certificates' ? 'clients' : tabName);
}

// ========================================================
// УПРАВЛЕНИЕ КОНФИГУРАЦИЕЙ СЕРВЕРА (Admin Only)
// ========================================================
let currentServerConfig = null;
let pushRoutesList = [];

// Загрузка текущих параметров сервера в форму
async function loadServerConfigForm() {
    const statusMsg = document.getElementById('serverConfigStatusMsg');
    if (statusMsg) {
        statusMsg.style.display = 'none';
        statusMsg.innerText = '';
    }

    try {
        const response = await fetch(`${BASE_PATH}/api/server/config?_=${new Date().getTime()}`);
        if (!checkAuthResponse(response)) return;
        const res = await response.json();

        let cfg = null;
        if (res && res.success && res.config) {
            cfg = res.config;
        } else if (res && res.config) {
            cfg = res.config;
        } else if (res && res.server_host !== undefined) {
            cfg = res;
        } else {
            console.error("Ошибка загрузки конфигурации сервера:", res);
            if (statusMsg) {
                statusMsg.style.display = 'block';
                statusMsg.style.color = '#ef4444';
                statusMsg.innerText = `Ошибка загрузки конфигурации: ${res.error || 'Не удалось получить параметры'}`;
            }
            return;
        }

        currentServerConfig = { ...cfg };

        // Заполняем поля ввода
        const hostEl = document.getElementById('cfgServerHost');
        const portEl = document.getElementById('cfgServerPort');
        const protoEl = document.getElementById('cfgServerProto');
        const subnetEl = document.getElementById('cfgServerSubnet');
        const netmaskEl = document.getElementById('cfgServerNetmask');
        const redirEl = document.getElementById('cfgRedirectGateway');
        const c2cEl = document.getElementById('cfgClientToClient');
        const nopullEl = document.getElementById('cfgRouteNopull');
        const devEnabledEl = document.getElementById('cfgDevNodeEnabled');
        const devNameEl = document.getElementById('cfgDevNodeName');
        const dns1El = document.getElementById('cfgDns1');
        const dns2El = document.getElementById('cfgDns2');

        if (hostEl) hostEl.value = cfg.server_host || '';
        if (portEl) portEl.value = cfg.port || 1194;
        if (protoEl) protoEl.value = (cfg.proto || 'udp').toLowerCase();
        if (subnetEl) subnetEl.value = cfg.subnet || '10.8.0.0';
        if (netmaskEl) netmaskEl.value = cfg.netmask || '255.255.255.0';
        if (redirEl) redirEl.checked = !!cfg.redirect_gateway;
        if (c2cEl) c2cEl.checked = !!cfg.client_to_client;
        if (nopullEl) nopullEl.checked = !!cfg.route_nopull;

        const isDevEnabled = cfg.dev_node_enabled !== false;
        if (devEnabledEl) devEnabledEl.checked = isDevEnabled;
        if (devNameEl) devNameEl.value = cfg.dev_node_name || 'VPN-ADAPTER';
        toggleDevNodeInput(isDevEnabled);

        pushRoutesList = Array.isArray(cfg.push_routes) ? [...cfg.push_routes] : [];
        renderPushRoutes();

        const dnsList = Array.isArray(cfg.push_dns) ? cfg.push_dns : [];
        if (dns1El) dns1El.value = dnsList[0] || '';
        if (dns2El) dns2El.value = dnsList[1] || '';

    } catch (e) {
        console.error("Ошибка запроса /api/server/config:", e);
    }
}

// Переключение доступности ввода имени адаптера dev-node
function toggleDevNodeInput(enabled) {
    const inputWrapper = document.getElementById('devNodeInputWrapper');
    const inputEl = document.getElementById('cfgDevNodeName');
    const explanation = document.getElementById('devNodeExplanation');

    if (!inputWrapper || !inputEl) return;

    inputEl.disabled = !enabled;
    if (enabled) {
        inputWrapper.classList.remove('input-disabled');
        if (explanation) {
            explanation.innerHTML = 'При включенном тумблере клиенты Windows связываются с указанным адаптером (Wintun).';
        }
    } else {
        inputWrapper.classList.add('input-disabled');
        if (explanation) {
            explanation.innerHTML = '<strong style="color:var(--warning);">Директива dev-node исключена:</strong> конфигурации клиентов будут использовать системный выбор адаптера.';
        }
    }
}

// Отрисовка списка маршрутов
function renderPushRoutes() {
    const container = document.getElementById('pushRoutesList');
    if (!container) return;
    container.innerHTML = '';

    if (pushRoutesList.length === 0) {
        container.innerHTML = `<span class="muted-italic">Маршруты в корпоративные подсети не добавлены</span>`;
        return;
    }

    pushRoutesList.forEach((route, idx) => {
        const item = document.createElement('div');
        item.className = 'tag-item';
        const span = document.createElement('span');
        span.textContent = route;
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'tag-remove-btn';
        btn.title = 'Удалить маршрут';
        btn.textContent = '✕';
        btn.addEventListener('click', () => removePushRoute(idx));
        item.appendChild(span);
        item.appendChild(btn);
        container.appendChild(item);
    });
}

// Добавление нового маршрута в список
function addPushRoute() {
    const input = document.getElementById('newRouteInput');
    if (!input) return;
    const val = input.value.trim();
    if (!val) return;

    if (pushRoutesList.includes(val)) {
        alert("Такой маршрут уже добавлен в список!");
        return;
    }

    pushRoutesList.push(val);
    renderPushRoutes();
    input.value = '';
}

// Удаление маршрута из списка
function removePushRoute(idx) {
    if (idx >= 0 && idx < pushRoutesList.length) {
        pushRoutesList.splice(idx, 1);
        renderPushRoutes();
    }
}

// Сборка объекта данных из формы сервера
function getProposedServerConfig() {
    const host = (document.getElementById('cfgServerHost')?.value || '').trim();
    const port = parseInt(document.getElementById('cfgServerPort')?.value || '1194', 10);
    const proto = (document.getElementById('cfgServerProto')?.value || 'udp').toLowerCase().trim();
    const subnet = (document.getElementById('cfgServerSubnet')?.value || '10.8.0.0').trim();
    const netmask = (document.getElementById('cfgServerNetmask')?.value || '255.255.255.0').trim();
    const redirectGateway = !!document.getElementById('cfgRedirectGateway')?.checked;
    const clientToClient = !!document.getElementById('cfgClientToClient')?.checked;
    const routeNopull = !!document.getElementById('cfgRouteNopull')?.checked;
    const devNodeEnabled = !!document.getElementById('cfgDevNodeEnabled')?.checked;
    const devNodeName = (document.getElementById('cfgDevNodeName')?.value || 'VPN-ADAPTER').trim();

    const dns = [];
    const dns1 = (document.getElementById('cfgDns1')?.value || '').trim();
    const dns2 = (document.getElementById('cfgDns2')?.value || '').trim();
    if (dns1) dns.push(dns1);
    if (dns2) dns.push(dns2);

    return {
        server_host: host,
        port: port,
        proto: proto,
        subnet: subnet,
        netmask: netmask,
        push_routes: [...pushRoutesList],
        push_dns: dns,
        redirect_gateway: redirectGateway,
        client_to_client: clientToClient,
        route_nopull: routeNopull,
        dev_node_enabled: devNodeEnabled,
        dev_node_name: devNodeName
    };
}

// Открытие модального окна подтверждения перезапуска с отображением diff изменений
function openRestartConfirmModal() {
    const proposed = getProposedServerConfig();

    if (!proposed.server_host) {
        alert("Пожалуйста, укажите внешний IP-адрес или домен сервера!");
        document.getElementById('cfgServerHost')?.focus();
        return;
    }
    if (isNaN(proposed.port) || proposed.port < 1 || proposed.port > 65535) {
        alert("Порт должен быть числом в диапазоне 1-65535!");
        document.getElementById('cfgServerPort')?.focus();
        return;
    }

    // Собираем различия (diff)
    const diffs = [];
    if (currentServerConfig) {
        if (currentServerConfig.server_host !== proposed.server_host) {
            diffs.push(`Внешний адрес: ${currentServerConfig.server_host || 'не задан'} -> ${proposed.server_host}`);
        }
        if (Number(currentServerConfig.port) !== proposed.port) {
            diffs.push(`Порт: ${currentServerConfig.port} -> ${proposed.port}`);
        }
        if ((currentServerConfig.proto || 'udp').toLowerCase() !== proposed.proto) {
            diffs.push(`Протокол: ${currentServerConfig.proto} -> ${proposed.proto.toUpperCase()}`);
        }
        if (currentServerConfig.subnet !== proposed.subnet || currentServerConfig.netmask !== proposed.netmask) {
            diffs.push(`Подсеть VPN: ${currentServerConfig.subnet}/${currentServerConfig.netmask} -> ${proposed.subnet}/${proposed.netmask}`);
        }
        if (!!currentServerConfig.redirect_gateway !== proposed.redirect_gateway) {
            diffs.push(`Redirect-Gateway: ${proposed.redirect_gateway ? 'Включено (весь трафик)' : 'Отключено'}`);
        }
        if (!!currentServerConfig.client_to_client !== proposed.client_to_client) {
            diffs.push(`Client-to-client: ${proposed.client_to_client ? 'Разрешено' : 'Запрещено'}`);
        }
        if (!!currentServerConfig.route_nopull !== proposed.route_nopull) {
            diffs.push(`Route-nopull: ${proposed.route_nopull ? 'Включено (только явные маршруты)' : 'Отключено'}`);
        }
        if (JSON.stringify(currentServerConfig.push_routes || []) !== JSON.stringify(proposed.push_routes)) {
            diffs.push(`Маршруты: [${(proposed.push_routes || []).join(', ') || 'нет'}]`);
        }
        if (JSON.stringify(currentServerConfig.push_dns || []) !== JSON.stringify(proposed.push_dns)) {
            diffs.push(`DNS: [${(proposed.push_dns || []).join(', ') || 'нет'}]`);
        }
        if (currentServerConfig.dev_node_enabled !== proposed.dev_node_enabled) {
            diffs.push(`Wintun dev-node: ${proposed.dev_node_enabled ? 'Включено' : 'Отключено'}`);
        }
        if (proposed.dev_node_enabled && currentServerConfig.dev_node_name !== proposed.dev_node_name) {
            diffs.push(`Имя адаптера dev-node: ${currentServerConfig.dev_node_name} -> ${proposed.dev_node_name}`);
        }
    }

    const summaryEl = document.getElementById('restartChangesSummary');
    if (summaryEl) {
        if (diffs.length === 0) {
            summaryEl.innerHTML = `<div>• Параметры конфигурации не изменены (будет выполнен профилактический перезапуск службы).</div>`;
        } else {
            summaryEl.innerHTML = diffs.map(d => `<div>• ${escapeHtml(d)}</div>`).join('');
        }
    }

    // Количество подключенных клиентов онлайн
    const onlineCount = allClients.filter(c => c.online).length;
    const onlineCounterEl = document.getElementById('restartOnlineCount');
    if (onlineCounterEl) onlineCounterEl.innerText = onlineCount;

    document.getElementById('serverRestartConfirmModal').classList.remove('hidden');
}

function closeRestartModal() {
    const modal = document.getElementById('serverRestartConfirmModal');
    if (modal) modal.classList.add('hidden');
}

// Применение конфигурации на сервере
async function executeSaveServerConfig() {
    const proposed = getProposedServerConfig();
    closeRestartModal();

    const statusMsg = document.getElementById('serverConfigStatusMsg');
    const indicator = document.getElementById('serviceIndicator');
    const restartBtn = document.getElementById('serviceRestartBtn');

    if (statusMsg) {
        statusMsg.style.display = 'block';
        statusMsg.className = 'status-msg';
        statusMsg.style.color = 'var(--warning)';
        statusMsg.innerText = 'Сохранение параметров и перезапуск службы OpenVPN...';
    }
    if (indicator) {
        indicator.className = 'service-status-badge status-loading';
        indicator.innerText = 'Перезапуск...';
    }
    if (restartBtn) restartBtn.classList.add('spinning');

    try {
        const response = await fetch(`${BASE_PATH}/api/server/config`, {
            method: 'POST',
            headers: authHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify(proposed)
        });

        if (!checkAuthResponse(response)) return;
        const res = await response.json();

        if (response.ok && res.success) {
            if (statusMsg) {
                statusMsg.style.color = 'var(--success)';
                statusMsg.innerText = 'Конфигурация успешно применена! Служба перезапущена.';
            }
            setTimeout(async () => {
                await checkServiceStatus();
                if (restartBtn) restartBtn.classList.remove('spinning');
                loadServerConfigForm();
                loadNodeSettings();
                loadClients();
                loadAuditLogs();
            }, 2500);
        } else {
            if (statusMsg) {
                statusMsg.style.color = 'var(--danger)';
                statusMsg.innerText = `Ошибка применения: ${res.error || 'Неизвестный сбой'}`;
            }
            if (restartBtn) restartBtn.classList.remove('spinning');
            checkServiceStatus();
        }
    } catch (e) {
        if (statusMsg) {
            statusMsg.style.color = 'var(--danger)';
            statusMsg.innerText = 'Ошибка соединения при сохранении конфигурации.';
        }
        if (restartBtn) restartBtn.classList.remove('spinning');
        checkServiceStatus();
    }
}

// ========================================================
// УПРАВЛЕНИЕ ПОЛЬЗОВАТЕЛЯМИ И РОЛЯМИ (Admin Only)
// ========================================================
async function loadUsersTable() {
    const tbody = document.getElementById('usersTableBody');
    if (!tbody) return;

    try {
        const response = await fetch(`${BASE_PATH}/api/users?_=${new Date().getTime()}`);
        if (!checkAuthResponse(response)) return;
        const users = await response.json();

        tbody.innerHTML = '';
        if (!Array.isArray(users) || users.length === 0) {
            tbody.innerHTML = `<tr><td colspan="6" class="table-empty-msg">Пользователи не найдены</td></tr>`;
            return;
        }

        users.forEach(u => {
            const row = document.createElement('tr');
            const uname = String(u.username || '');
            const dname = String(u.display_name || uname);
            
            const sourceBadge = (u.auth_source === 'central' || u.auth_source === 'ldap')
                ? `<span class="source-tag sso" title="Единая точка входа (SSO / Active Directory)">SSO / AD</span>`
                : `<span class="source-tag local">Локальный</span>`;

            row.innerHTML = `
                <td class="cell-primary cell-mono-strong" data-label="Пользователь">${escapeHtml(uname)}</td>
                <td data-label="Имя">${escapeHtml(dname)}</td>
                <td data-label="Источник">${sourceBadge}</td>
                <td data-label="Роль"></td>
                <td class="cell-date" data-label="Последний вход">${escapeHtml(u.last_login || 'Нет данных')}</td>
                <td class="cell-date" data-label="Создан">${escapeHtml(u.created_at || 'Нет данных')}</td>
            `;

            const roleCell = row.querySelector('td[data-label="Роль"]');
            const select = document.createElement('select');
            select.className = 'role-select';
            select.setAttribute('aria-label', `Роль пользователя ${uname}`);
            const optOp = document.createElement('option');
            optOp.value = 'operator';
            optOp.textContent = 'Оператор';
            optOp.selected = u.role === 'operator';
            const optAdm = document.createElement('option');
            optAdm.value = 'admin';
            optAdm.textContent = 'Администратор';
            optAdm.selected = u.role === 'admin';
            select.appendChild(optOp);
            select.appendChild(optAdm);
            select.addEventListener('change', () => changeUserRole(u.id, select.value, uname));
            roleCell.appendChild(select);

            tbody.appendChild(row);
        });

    } catch (e) {
        console.error("Ошибка загрузки пользователей:", e);
        tbody.innerHTML = `<tr><td colspan="6" class="table-empty-msg danger-strong">Ошибка связи при загрузке пользователей</td></tr>`;
    }
}

// Изменение роли пользователя
async function changeUserRole(userId, newRole, username) {
    try {
        const response = await fetch(`${BASE_PATH}/api/users/update-role/${userId}`, {
            method: 'POST',
            headers: authHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify({ role: newRole })
        });

        if (!checkAuthResponse(response)) return;
        const res = await response.json();

        if (response.ok && res.success) {
            loadAuditLogs();
        } else {
            alert(`Не удалось изменить роль для ${username}: ${res.error || 'Ошибка'}`);
            loadUsersTable();
        }
    } catch {
        alert("Ошибка соединения с сервером при смене роли.");
        loadUsersTable();
    }
}


// Управление темой оформления
function initThemeToggle() {
    const themeToggleBtn = document.getElementById('theme-toggle');
    if (!themeToggleBtn) return;
    
    const sunIcon = themeToggleBtn.querySelector('.sun-icon');
    const moonIcon = themeToggleBtn.querySelector('.moon-icon');

    if (document.documentElement.classList.contains('light-theme')) {
        sunIcon.classList.add('hidden');
        moonIcon.classList.remove('hidden');
    }

    themeToggleBtn.addEventListener('click', () => {
        document.documentElement.classList.toggle('light-theme');
        const isLight = document.documentElement.classList.contains('light-theme');
        localStorage.setItem('theme', isLight ? 'light' : 'dark');
        
        if (isLight) {
            sunIcon.classList.add('hidden');
            moonIcon.classList.remove('hidden');
        } else {
            sunIcon.classList.remove('hidden');
            moonIcon.classList.add('hidden');
        }
    });
}

// Управление цветовой палитрой оформления
function initPalettePicker() {
    const savedPalette = localStorage.getItem('theme_palette') || 'classic';
    document.documentElement.setAttribute('data-palette', savedPalette);

    const toggleBtn = document.getElementById('palette-toggle-btn');
    const menu = document.getElementById('paletteMenu');
    if (!toggleBtn || !menu) return;

    function updateActiveOption(palette) {
        menu.querySelectorAll('.palette-option').forEach(btn => {
            btn.classList.toggle('active', btn.dataset.paletteVal === palette);
        });
    }
    updateActiveOption(savedPalette);

    toggleBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        menu.classList.toggle('hidden');
    });

    document.addEventListener('click', (e) => {
        if (!menu.contains(e.target) && !toggleBtn.contains(e.target)) {
            menu.classList.add('hidden');
        }
    });

    menu.querySelectorAll('.palette-option').forEach(btn => {
        btn.addEventListener('click', (e) => {
            e.stopPropagation();
            const palette = btn.dataset.paletteVal;
            document.documentElement.setAttribute('data-palette', palette);
            localStorage.setItem('theme_palette', palette);
            updateActiveOption(palette);
            menu.classList.add('hidden');
        });
    });
}

// Валидация вводимого IP-адреса и предотвращение конфликтов (CCD)
function checkIpConflict(ipStr, excludeName = null) {
    if (!ipStr) return null;
    ipStr = ipStr.trim();
    if (!ipStr || ipStr.toLowerCase() === 'dynamic') return null;

    // Проверка синтаксиса IPv4
    const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
    if (!ipv4Regex.test(ipStr)) {
        return "Некорректный формат IPv4-адреса (пример: 10.127.8.50)";
    }

    const parts = ipStr.split('.').map(Number);
    for (const p of parts) {
        if (p < 0 || p > 255) return "Октеты IPv4 должны быть в диапазоне 0–255";
    }

    // Проверка на совпадение с активными клиентами
    const conflict = allClients.find(c => 
        c.status === 'Active' && 
        c.ip && 
        c.ip.toLowerCase() !== 'dynamic' &&
        c.ip === ipStr &&
        (!excludeName || c.name.toLowerCase() !== excludeName.toLowerCase())
    );

    if (conflict) {
        return `IP ${ipStr} уже закреплен за активным клиентом «${conflict.name}»`;
    }

    return null;
}

function initIpValidation() {
    const customIpInp = document.getElementById('customIpInput');
    const customIpValMsg = document.getElementById('customIpValidationMsg');
    if (customIpInp && customIpValMsg) {
        customIpInp.addEventListener('input', () => {
            const warning = checkIpConflict(customIpInp.value);
            if (warning) {
                customIpValMsg.style.display = 'block';
                customIpValMsg.style.color = '#ef4444';
                customIpValMsg.innerText = warning;
                customIpInp.style.borderColor = '#ef4444';
            } else {
                customIpValMsg.style.display = 'none';
                customIpValMsg.innerText = '';
                customIpInp.style.borderColor = '';
            }
        });
    }

    const detailIpInp = document.getElementById('detailIpInput');
    const detailIpValMsg = document.getElementById('detailIpValidationMsg');
    if (detailIpInp && detailIpValMsg) {
        detailIpInp.addEventListener('input', () => {
            const currentName = currentDetailClient ? currentDetailClient.name : null;
            const warning = checkIpConflict(detailIpInp.value, currentName);
            if (warning) {
                detailIpValMsg.style.display = 'block';
                detailIpValMsg.style.color = '#ef4444';
                detailIpValMsg.innerText = warning;
                detailIpInp.style.borderColor = '#ef4444';
            } else {
                detailIpValMsg.style.display = 'none';
                detailIpValMsg.innerText = '';
                detailIpInp.style.borderColor = '';
            }
        });
    }
}

// Управление шириной рабочей области (Компактный 1440px / На всю ширину 100%)
function initLayoutToggle() {
    const layoutToggle = document.getElementById('layout-toggle');
    if (!layoutToggle) return;

    function updateLayoutIcons(isFull) {
        const expandIcon = layoutToggle.querySelector('.expand-icon');
        const compressIcon = layoutToggle.querySelector('.compress-icon');
        if (isFull) {
            layoutToggle.title = 'Компактный вид (1440px)';
            if (expandIcon) expandIcon.classList.add('hidden');
            if (compressIcon) compressIcon.classList.remove('hidden');
        } else {
            layoutToggle.title = 'На всю ширину (100%)';
            if (expandIcon) expandIcon.classList.remove('hidden');
            if (compressIcon) compressIcon.classList.add('hidden');
        }
    }

    const isFullInitial = localStorage.getItem('layout_width') !== 'compact';
    if (isFullInitial) {
        document.body.classList.add('layout-fullwidth');
        document.documentElement.classList.add('layout-fullwidth');
    }
    updateLayoutIcons(isFullInitial);

    layoutToggle.addEventListener('click', () => {
        const isFull = document.body.classList.contains('layout-fullwidth');
        if (isFull) {
            document.body.classList.remove('layout-fullwidth');
            document.documentElement.classList.remove('layout-fullwidth');
            localStorage.setItem('layout_width', 'compact');
            updateLayoutIcons(false);
        } else {
            document.body.classList.add('layout-fullwidth');
            document.documentElement.classList.add('layout-fullwidth');
            localStorage.setItem('layout_width', 'full');
            updateLayoutIcons(true);
        }
    });
}

// Инициализация при загрузке страницы
window.onload = function() {
    loadClients();
    checkServiceStatus();
    loadNodeSettings();
    loadAuditLogs();
    initThemeToggle();
    initPalettePicker();
    initLayoutToggle();
    initIpValidation();
    
    // Периодическое обновление данных раз в 10 секунд
    setInterval(function() {
        checkServiceStatus();
        if (currentTab === 'clients') {
            loadClients();
        } else if (currentTab === 'audit') {
            loadAuditLogs();
        } else if (currentTab === 'users') {
            loadUsersTable();
        }
    }, 10000);
};

