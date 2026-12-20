package nodesapi

import (
	"context"
	"errors"
	"os/exec"
	"strings"
)

// Only the embedded script's known refusals may reach the UI or event log.
// SSH banners, tracebacks, paths and command output are not diagnostics.
type camoFailure struct{ code, message string }

func (e camoFailure) Error() string    { return e.message }
func (e camoFailure) CamoCode() string { return e.code }

// Drain stderr even on overflow so the child cannot block before a decision.
type camoStderr []byte

func (b *camoStderr) Write(p []byte) (int, error) {
	*b = append(*b, p[:min(len(p), 1025-len(*b))]...)
	return len(p), nil
}

func camoRefusal(ctx context.Context, failure error, stderr []byte) error {
	if ctx.Err() != nil {
		return camoFailure{"timeout", "проверка или восстановление CAMO прерваны; повторите проверку"}
	}
	var exit *exec.ExitError
	if !errors.As(failure, &exit) {
		return nil
	}
	if exit.ExitCode() == 255 {
		return camoFailure{"ssh", "потеряно SSH-соединение; результат не подтверждён"}
	}
	if exit.ExitCode() != 1 || len(stderr) > 1024 {
		return nil
	}
	msg, ok := strings.CutPrefix(strings.TrimSuffix(string(stderr), "\n"), "CAMO_ERROR ")
	if !ok {
		return nil
	}
	var code string
	switch msg {
	case "конфликт: нестандартная конфигурация REALITY ноды", "изменилась конфигурация Xray ноды",
		"не подтверждён штатный запуск Xray ноды", "Xray ноды не принял конфигурацию REALITY",
		"не удалось применить конфигурацию Xray ноды":
		code = "reality_config"
	case "откат Xray ноды не подтверждён":
		code = "reality_rollback"
	case "конфликт: нестандартные настройки certbot":
		code = "certbot_config"
	case "конфликт: другие настройки продления сертификата",
		"конфликт: две настройки продления сертификата",
		"конфликт: сертификат без настроек продления",
		"конфликт: чужой deploy-hook",
		"certbot не настроил продление сертификата",
		"изменились настройки продления сертификата",
		"не удалось безопасно переместить настройки продления":
		code = "certbot_renewal"
	case "не удалось проверить плагин nginx для certbot",
		"не найден плагин nginx для продления сертификата certbot":
		code = "certbot_plugin"
	case "конфликт: некорректный сертификат или отсутствует SAN",
		"конфликт: права ключа или состав цепочки сертификата nginx",
		"не подтверждены ключ и действующий сертификат nginx для домена",
		"конфликт: несколько сертификатов одного домена",
		"конфликт: неполный или отложенный сертификат nginx",
		"конфликт: сертификат не только для домена ноды",
		"нужен ремонт сертификата работающего сайта",
		"конфликт: разные версии файлов сертификата",
		"конфликт: неполный отложенный сертификат",
		"конфликт: посторонняя ссылка сертификата",
		"конфликт: некорректная ссылка сертификата",
		"конфликт: неизвестные файлы сертификата",
		"конфликт: посторонний файл в архиве сертификата",
		"не подтверждён сертификат nginx",
		"HTTPS: недействительный сертификат домена":
		code = "certificate"
	case "nginx не отдаёт проверочный файл ACME",
		"certbot: проверьте DNS A/AAAA и доступность TCP 80":
		code = "acme"
	case "конфликт: TCP 443 занят другой службой",
		"конфликт: TCP 8443 занят другой службой",
		"конфликт: TCP 80 занят другой службой",
		"конфликт: нестандартные порты nginx":
		code = "port_busy"
	case "конфликт: чужая конфигурация nginx или другой домен",
		"конфликт: nginx не подключает только наш сайт",
		"конфликт: найдены другие сайты или конфиги nginx",
		"конфликт: работает чужой nginx",
		"не удалось определить владельца nginx",
		"нет конфигурации HTTPS для домена",
		"изменилось состояние nginx",
		"ошибка: nginx -T",
		"ошибка: nginx -t",
		"ошибка: systemctl reload":
		code = "nginx_config"
	case "nginx не слушает TCP 443",
		"nginx не слушает TCP 8443",
		"HTTPS: нет ответа локального nginx на TCP 8443",
		"HTTPS: нет ответа локального nginx на TCP 443",
		"HTTPS: ожидался код 200",
		"HTTPS: содержимое не совпадает с index.html":
		code = "https"
	case "нужен непустой index.html в корне сайта",
		"пустой index.html",
		"изменились файлы сайта",
		"небезопасные владелец или права сайта",
		"ссылки и специальные файлы запрещены",
		"слишком большой сайт",
		"исполняемый файл запрещён",
		"не удалось атомарно заменить сайт":
		code = "site"
	case "ошибка: systemctl enable",
		"неизвестное состояние certbot.timer",
		"неизвестное состояние nginx.service",
		"ошибка: systemctl start":
		code = "service"
	case "ошибка: apt-get update",
		"ошибка: apt-get install":
		code = "packages"
	case "уже идёт публикация сайта":
		code = "busy"
	case "нужен DNS-домен ноды, не IP":
		code = "domain"
	default:
		if !strings.HasPrefix(msg, "небезопасный путь или права: ") {
			return nil
		}
		return camoFailure{"unsafe_path", "небезопасный путь или права файлов CAMO"}
	}
	return camoFailure{code, msg}
}
