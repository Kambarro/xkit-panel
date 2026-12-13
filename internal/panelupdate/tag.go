package panelupdate

// Валидация тегов и каналов обновления панели.
// main (stable): X.Y.Z — только цифры и точки, 3 компонента.
// dev (prerelease): X.Y.Z-dev.N — суффикс -dev.<число>.
// Защита от shell injection: строжайший whitelist символов.

import "regexp"

// tagStableRe — X.Y.Z, каждая цифра 0-9 ( SemVer-подобный, owner convention).
var tagStableRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// tagDevRe — X.Y.Z-dev.N, N — порядковый номер dev-сборки.
var tagDevRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+-dev\.[0-9]+$`)

// ValidTag проверяет что тег соответствует формату канала.
// main: X.Y.Z (stable). dev: X.Y.Z-dev.N (prerelease).
// Строжайший regex → никакой shell injection через JSON-поле.
func ValidTag(tag, channel string) bool {
	switch channel {
	case "main":
		return tagStableRe.MatchString(tag)
	case "dev":
		return tagDevRe.MatchString(tag)
	default:
		return false
	}
}

// ValidChannel — только main (stable) или dev.
func ValidChannel(channel string) bool {
	return channel == "main" || channel == "dev"
}

// ChannelForTag определяет канал по формату тега.
func ChannelForTag(tag string) string {
	if tagDevRe.MatchString(tag) {
		return "dev"
	}
	if tagStableRe.MatchString(tag) {
		return "main"
	}
	return ""
}
