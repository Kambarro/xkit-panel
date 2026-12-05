// Package mtuprobe — бинарный поиск path MTU по DF-пингам (этап 1.4).
// Отделено от internal/api: чистая логика поиска, транспорт пинга передаётся
// функцией (в панели — ping -M do с хоста мастера).
package mtuprobe

// Search ищет максимальный MTU в [lo, hi], при котором проба ok(mtu) проходит.
// ok должен быть монотонной: если проходит большой MTU, проходят и меньшие.
// Возвращает лучший найденный MTU и число успешных проб: successes == 0 значит
// «ни одна проба не прошла» — измерение не состоялось (вызывающий не должен
// выдавать lo за результат).
func Search(lo, hi int, ok func(mtu int) bool) (best, successes int) {
	best = lo
	for lo <= hi {
		mid := (lo + hi) / 2
		if ok(mid) {
			successes++
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best, successes
}