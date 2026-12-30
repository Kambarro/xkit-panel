package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kambarro/xkit-panel/internal/auth"
	"github.com/kambarro/xkit-panel/internal/backup"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/restore"
	"github.com/kambarro/xkit-panel/internal/store"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// RESCUE-CLI (P1 #7, panels-research Remnawave rescue-cli / Hiddify CLI / 3x-ui меню x-ui).
// УРОК (владелец): «забыла пароль / панель не открывается» — без паники и SSH-экспедиций.
// Подкоманды через SSH на сервер: reset-password / admin-url / status / restore / help.
// CLI нужен ТОЛЬКО для первой установки и аварийного переезда (директива владельца).

func runRescueCLI(cmd string) {
	if cmd == "help" || cmd == "--help" || cmd == "-h" {
		fmt.Print(rescueHelp)
		return
	}
	raw := env("XKIT_DB", "/var/lib/xkit-panel/panel.db")
	dbPath, err := panelupdate.PanelDBPath(raw)
	if err == nil && cmd != "restore" {
		err = panelupdate.CheckMigrationPrerequisite(dbPath, Version)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	switch cmd {
	case "reset-password":
		rescueResetPassword(dbPath)
	case "admin-url":
		rescueAdminURL(dbPath)
	case "status":
		rescueStatus(dbPath)
	case "restore":
		rescueRestore(raw) // Имя записи в архиве зависит от исходного пути.
	}
}

const rescueHelp = `XKIT Panel — аварийный CLI (через SSH на сервер)

  xkit-panel reset-password   Сбросить пароль админа (новый одноразовый, сменить при входе)
  xkit-panel admin-url        Показать адрес панели + логин (если забыли URL)
  xkit-panel status           Статус: панель/Xray/ноды/клиенты/бэкапы
  xkit-panel --check-tls-renewal   Проверить настройки продления TLS без изменений
  xkit-panel --repair-tls-renewal --confirm ДОМЕН   Проверить и настроить продление через webroot
  xkit-panel restore [файл]   Восстановить из бэкапа (последний или указанный tar.gz)
  xkit-panel help             Эта справка

Пароль/логин также в /var/lib/xkit-panel/first-login.txt после сброса.
`

func rescueResetPassword(dbPath string) {
	st, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "store: %v\n", err)
		os.Exit(1)
	}
	defer st.Close()
	au := auth.New(st)
	user := au.AdminUsername()
	if user == "" {
		fmt.Fprintln(os.Stderr, "админ не найден в базе")
		os.Exit(1)
	}
	newPass := randPassword()
	if err := au.ResetPassword(user, newPass); err != nil {
		fmt.Fprintf(os.Stderr, "reset: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Пароль сброшен.\n  login: %s\n  одноразовый пароль: %s\n  Сменить при входе. Все активные сессии завершены.\n", user, newPass)
	os.WriteFile(parentDir(dbPath)+"/first-login.txt", []byte(fmt.Sprintf("login=%s\npassword=%s\nодноразовый — сменить при входе\n", user, newPass)), 0600)
}

func rescueAdminURL(dbPath string) {
	st, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "store: %v\n", err)
		os.Exit(1)
	}
	defer st.Close()
	// УРОК (live): CLI через SSH не наследует env systemd-сервиса — читаем drop-in.
	domain := env("XKIT_DOMAIN", "")
	secret := env("XKIT_SECRET_PATH", "")
	if domain == "" || secret == "" {
		d, s := readServiceEnv()
		if domain == "" {
			domain = d
		}
		if secret == "" {
			secret = s
		}
	}
	if domain == "" {
		domain = "localhost"
	}
	au := auth.New(st)
	user := au.AdminUsername()
	url := "https://" + domain + "/"
	if secret != "" {
		url += strings.Trim(secret, "/") + "/"
	}
	fmt.Printf("Адрес панели: %s\n  login: %s\n", url, user)
	fmt.Println("Пароль: если забыли — xkit-panel reset-password")
	if b, err := os.ReadFile(parentDir(dbPath) + "/first-login.txt"); err == nil {
		fmt.Printf("\nПоследний сброс:\n%s", string(b))
	}
}

// readServiceEnv — читает XKIT_DOMAIN/XKIT_SECRET_PATH из systemd unit + drop-in панели
// (CLI через SSH не наследует Environment сервиса). УРОК live: DOMAIN/SECRET в основном
// unit, drop-in только pass/reality — читаем ОБА.
func readServiceEnv() (domain, secret string) {
	files := []string{"/etc/systemd/system/xkit-panel.service"}
	matches, _ := filepath.Glob("/etc/systemd/system/xkit-panel.service.d/*.conf")
	files = append(files, matches...)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "Environment=") {
				for _, kv := range strings.Fields(strings.TrimPrefix(line, "Environment=")) {
					if strings.HasPrefix(kv, "XKIT_DOMAIN=") {
						domain = strings.TrimPrefix(kv, "XKIT_DOMAIN=")
					}
					if strings.HasPrefix(kv, "XKIT_SECRET_PATH=") {
						secret = strings.TrimPrefix(kv, "XKIT_SECRET_PATH=")
					}
				}
			}
		}
	}
	return
}

func rescueStatus(dbPath string) {
	fmt.Println("=== XKIT Panel status ===")
	// сервисы
	for _, svc := range []string{"xkit-panel", "xray", "nginx"} {
		out, _ := exec.Command("systemctl", "is-active", svc).Output()
		fmt.Printf("  %-14s %s\n", svc, strings.TrimSpace(string(out)))
	}
	st, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "store: %v\n", err)
		return
	}
	defer st.Close()
	var nodes, clients, alive int
	st.DB().QueryRow(`SELECT COUNT(*) FROM nodes`).Scan(&nodes)
	st.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE health='alive'`).Scan(&alive)
	st.DB().QueryRow(`SELECT COUNT(*) FROM clients WHERE enabled=1`).Scan(&clients)
	fmt.Printf("  ноды:          %d (живых %d)\n", nodes, alive)
	fmt.Printf("  клиенты:       %d активных\n", clients)
	// бэкапы
	backupDir := env("XKIT_BACKUP_DIR", parentDir(dbPath)+"/backups")
	if entries, err := os.ReadDir(backupDir); err == nil {
		cnt := 0
		var latest string
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "xkit-panel-backup-") && strings.HasSuffix(e.Name(), ".tar.gz") {
				cnt++
				latest = e.Name()
			}
		}
		fmt.Printf("  бэкапы:        %d (последний: %s)\n", cnt, latest)
	} else {
		fmt.Println("  бэкапы:        нет директории")
	}
	// AWG
	if out, err := exec.Command("ip", "-br", "addr", "show", "awg0").Output(); err == nil && len(out) > 0 {
		fmt.Printf("  AmneziaWG:     %s\n", strings.TrimSpace(string(out)))
	}
}

// systemdRunner — ServiceRunner через systemctl. CLI restore запускается либо
// через systemd-run (transient unit, своя cgroup — R01: stop xkit-panel НЕ убивает
// restore), либо по SSH (отдельная session). В обоих случаях CLI НЕ в cgroup
// xkit-panel → stop безопасен. Ошибки systemctl проверяются, не глотаются.
type systemdRunner struct{}

// interpretIsActive разбирает вывод+ошибку `systemctl is-active` в (active, err).
// exit 3 (inactive) / 4 (failed) — легитимно «не активен», ошибка НЕ
// propagated (не запустим при rollback — но и не врём про сбой). Прочие ошибки
// (DBus/permission/tool missing/не 3-не 4) — propagated: прежний код глотал
// ЛЮБУЮ ошибку как inactive, маскируя реальный сбой (parent core использует
// эту ошибку как prereq при capture-active).
func interpretIsActive(out []byte, err error) (bool, error) {
	if err == nil {
		return strings.TrimSpace(string(out)) == "active", nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && (exitErr.ExitCode() == 3 || exitErr.ExitCode() == 4) {
		return false, nil // inactive/failed — не активен, не ошибка
	}
	return false, err // DBus/permission/tool-missing/прочее — propagate
}

func (systemdRunner) IsActive(svc string) (bool, error) {
	out, err := exec.Command("systemctl", "is-active", svc).Output()
	return interpretIsActive(out, err)
}
func (systemdRunner) Stop(svcs ...string) error {
	args := append([]string{"stop"}, svcs...)
	return exec.Command("systemctl", args...).Run()
}
func (systemdRunner) Start(svcs ...string) error {
	args := append([]string{"start"}, svcs...)
	return exec.Command("systemctl", args...).Run()
}

// backupFileNames — фильтрует бэкап-имена (xkit-panel-backup-*.tar.gz) из записей
// каталога. Pure helper (логика без ФС-зависимостей).
func backupFileNames(entries []os.DirEntry) []string {
	var names []string
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, "xkit-panel-backup-") && strings.HasSuffix(n, ".tar.gz") {
			names = append(names, n)
		}
	}
	return names
}

// latestBackup — лексикографически последнее имя бэкапа (sort + last). Pure
// helper: прежний код сравнивал basename с абсолютным путём (всегда true) →
// выбор зависел от порядка ReadDir, не от имени. ISO-ish имена → lex == chrono.
func latestBackup(names []string) string {
	if len(names) == 0 {
		return ""
	}
	s := make([]string, len(names))
	copy(s, names)
	sort.Strings(s)
	return s[len(s)-1]
}

// restoreFailureMessage — честное сообщение о сбое restore: конкретный err +
// страховочный снапшот ТОЛЬКО если создан. Прежний код ВСЕГДА печатал «данные и
// сервисы восстановлены» даже при rollback/preflight failure — гарантия убрана.
// safetyExists = файл .restore-safety существует (snapshot создаётся после
// успешного preflight → false при preflight-failure, true после stop).
func restoreFailureMessage(err error, safetyPath string, safetyExists bool) string {
	msg := fmt.Sprintf("✗ Восстановление не удалось: %v", err)
	if safetyExists {
		msg += "\n  Страховочный снапшот: " + safetyPath
	}
	msg += "\n  Проверьте: xkit-panel status"
	return msg
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func rescueRestore(dbPath string) {
	backupDir := env("XKIT_BACKUP_DIR", parentDir(dbPath)+"/backups")
	// аргумент: путь к файлу или последний бэкап (lex-latest над именами).
	var archive string
	if len(os.Args) > 2 {
		archive = os.Args[2]
	} else {
		entries, err := os.ReadDir(backupDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "бэкапы не найдены: %v\n", err)
			os.Exit(1)
		}
		sel := latestBackup(backupFileNames(entries))
		if sel == "" {
			fmt.Fprintln(os.Stderr, "нет бэкапов для восстановления")
			os.Exit(1)
		}
		archive = filepath.Join(backupDir, sel)
	}
	if _, err := os.Stat(archive); err != nil {
		fmt.Fprintf(os.Stderr, "архив не найден: %s\n", archive)
		os.Exit(1)
	}
	fmt.Printf("Восстановление из: %s\n", archive)

	// Единый движок restore (CLI и API): preflight ДО stop, VACUUM INTO safety,
	// staged writes, проверка каждой ошибки, откат на сбое, сохранение текущих
	// админов/identity, очистка sessions. R01–R03. Unit — durable идентификатор
	// job: API передаёт через --setenv=XKIT_RESTORE_UNIT; CLI standalone — пусто
	// (core write тогда без unit, но статус-логика restoreStatus работает и так).
	statusPath := parentDir(dbPath) + "/restore-status.json"
	deps := restore.Deps{
		DBPath:         dbPath,
		DataDir:        parentDir(dbPath),
		XrayConfigPath: "/usr/local/etc/xray/config.json",
		XrayBinary:     "/usr/local/bin/xray",
		CamoDir:        "/var/www/camo-custom",
		Services:       systemdRunner{},
		Status:         restore.FileStatusWriter{Path: statusPath, Unit: os.Getenv("XKIT_RESTORE_UNIT")},
	}
	safetyPath := dbPath + ".restore-safety"
	// A web job has already been decrypted and pinned by the owner session.
	if os.Getenv("XKIT_RESTORE_UNIT") == "" {
		src, plain, err := openRescueArchive(archive, readRescuePassword)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if plain != nil {
			defer plain.Close()
		}
		archive = src
	}
	if err := restore.Apply(archive, deps); err != nil {
		// Честный сбой: конкретный err + safety только если создан. НЕТ гарантии
		// «данные/сервисы восстановлены» (мог быть rollback/preflight failure).
		// Не стартуем изначально выключенный сервис — restartActive в core.
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, restoreFailureMessage(err, safetyPath, fileExists(safetyPath)))
		os.Exit(1)
	}
	fmt.Println("\n✓ Восстановление завершено.")
	fmt.Println("  UUID/subId перенесены из архива. Проверьте прежний домен и доступность нод.")
	fmt.Printf("  SSH-порт: текущий сохранён (не из архива).\n")
	fmt.Printf("  Auth: текущий сохранён (пароль/секрет не изменены; все сессии завершены).\n")
	fmt.Printf("  Страховочный снапшот: %s.restore-safety\n", dbPath)
	fmt.Println("  Проверьте: xkit-panel status")
}

// Never take a passphrase in argv or the environment. The installer also
// enters here; stdin may belong to a shell pipeline rather than the terminal.
func readRescuePassword() ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("для зашифрованной копии откройте интерактивный терминал или загрузите её в панели")
	}
	defer tty.Close()
	// An immediate paste can arrive before ReadPassword turns off echo.
	fd := int(tty.Fd())
	state, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	hidden := *state
	hidden.Lflag &^= unix.ECHO
	if err = unix.IoctlSetTermios(fd, unix.TCSETS, &hidden); err != nil {
		return nil, err
	}
	defer unix.IoctlSetTermios(fd, unix.TCSETS, state)
	if _, err = fmt.Fprint(tty, "Пароль резервной копии: "); err != nil {
		return nil, err
	}
	pw, err := term.ReadPassword(fd)
	fmt.Fprintln(tty)
	return pw, err
}
func openRescueArchive(path string, read func() ([]byte, error)) (string, *os.File, error) {
	_, err := backup.Unlock(path, "")
	if !errors.Is(err, backup.ErrPassword) {
		return path, nil, err
	}
	for range 3 {
		pass, e := read()
		if e != nil {
			return "", nil, e
		}
		f, e := backup.Unlock(path, string(pass))
		clear(pass)
		if e == nil && f != nil {
			return backup.UnlockedPath(f), f, nil
		}
		if e == nil {
			return "", nil, errors.New("архив изменился во время ввода пароля")
		}
		if !errors.Is(e, backup.ErrPassword) && !errors.Is(e, backup.ErrUnlock) {
			return "", nil, e
		}
		fmt.Fprintln(os.Stderr, backup.ErrUnlock)
	}
	return "", nil, backup.ErrUnlock
}
