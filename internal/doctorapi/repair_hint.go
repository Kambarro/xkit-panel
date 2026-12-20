package doctorapi

// В интерфейс и обезличенный отчёт попадают только готовые подсказки,
// не вывод команд с мастера или ноды. Код не разрешает выполнение ремонта.
type RepairHint struct {
	Code string `json:"code"`
	RU   string `json:"ru"`
	EN   string `json:"en"`
}

var masterHints = []RepairHint{
	{"f2b_check", "Не удалось проверить Fail2ban. Повторите диагностику.", "Could not verify Fail2ban. Run Doctor again."},
	{"ssh_listener", "Не подтверждён владелец порта SSH. Проверьте слушающие процессы sshd.", "SSH port ownership is unclear. Check the sshd listeners."},
	{"ssh_socket", "Не удалось связать сокет с sshd. Проверьте порт ssh.socket и связанную службу SSH.", "Could not match the socket to sshd. Check the ssh.socket port and the associated SSH service."},
	{"ssh_port", "Сверьте порт SSH в панели, файле установки и действующей службе.", "Compare the SSH port in the panel, installation file and running service."},
	{"f2b_policy", "Настройки Fail2ban не распознаны как штатные. Проверьте локальные изменения.", "Fail2ban settings do not match a supported configuration. Review local changes."},
	{"f2b_jail", "Проверьте запуск Fail2ban и активное действие для sshd.", "Check the Fail2ban service and active sshd jail action."},
	{"f2b_nft", "Не удалось подтвердить правило sshd. Сверьте действие Fail2ban и правила nftables.", "Could not verify the sshd rule. Compare the Fail2ban action with nftables rules."},
	{"f2b_bans", "Не удалось сверить блокировки Fail2ban с nftables. Повторите проверку.", "Could not reconcile Fail2ban bans with nftables. Run Doctor again."},
	{"f2b_pending", "Повторите проверку после первой блокировки. Создавать тестовый бан не нужно.", "Check again after the first ban. No test ban is necessary."},
}

var nodeHints = []RepairHint{
	{"ufw_check", "Безопасность изменения UFW не подтверждена. Повторите диагностику.", "Could not confirm a safe UFW change. Run Doctor again."},
	{"ufw_inventory", "Не удалось подтвердить адреса ноды. Проверьте сетевые интерфейсы.", "Could not verify node addresses. Check the network interfaces."},
	{"ufw_ipv6", "Проверьте адреса IPv6 и отдельное разрешение UDP для мастера. Не открывайте порт для всех.", "Check IPv6 addresses and the master-specific UDP rule. Do not open the port to everyone."},
	{"ufw_route", "Не подтверждён рабочий маршрут. Сверьте адрес ноды и маршрут с мастера.", "Could not verify the active route. Check the node address and route from the master."},
	{"ufw_scope", "Проверьте, разрешён ли UDP 443 именно с адреса мастера для каждой активной семьи IP.", "Check that UDP 443 is allowed specifically from the master for each active IP family."},
	{"ufw_rules", "Проверьте владельца и порядок правил UDP 443. Панель меняет только однозначно распознанные правила XKIT.", "Review UDP 443 rule ownership and order. Only unambiguous XKIT rules can be changed."},
	{"ufw_policy", "Проверьте политики UFW по умолчанию для входящих и исходящих соединений.", "Check the default incoming and outgoing UFW policies."},
	{"ufw_web", "Проверьте доступность CAMO по HTTP и HTTPS.", "Check CAMO availability over HTTP and HTTPS."},
	{"ufw_ssh", "Проверьте SSH-доступ мастера к ноде и права на проверку UFW.", "Check SSH access from the master and permissions to inspect UFW."},
	{"ufw_tunnel", "Проверьте работу Hysteria2 и соответствие исходящего туннеля настройкам ноды.", "Check Hysteria2 connectivity and compare the outbound tunnel with the node settings."},
	{"ufw_unavailable", "Не удалось проверить UFW. Убедитесь, что он установлен и активен.", "Could not verify UFW. Check that it is installed and active."},
	{"ufw_unsupported", "Исправление доступно только для доменных нод Hysteria2 на UDP 443 с подтверждённым SSH.", "Repair requires a domain-based Hysteria2 node on UDP 443 with verified SSH."},
}

// Первая подсказка — безопасный ответ для неизвестного кода.
func repairHint(hints []RepairHint, code string) *RepairHint {
	for i := range hints {
		if hints[i].Code == code {
			return &hints[i]
		}
	}
	return &hints[0]
}
