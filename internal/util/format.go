// Package util — небольшие общие хелперы, которые раньше были скопированы
// по пакетам (humanBytes в 4 местах, nowUnix в 3, ufwActive в 2).
// Одна логика = одна точка.
package util

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// HumanBytes — компактный размер для UI/уведомлений: 1.5 ГБ, 812 МБ, 47 Б.
func HumanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d Б", n)
	}
	units := []string{"КБ", "МБ", "ГБ", "ТБ", "ПБ"}
	f := float64(n)
	i := -1
	for f >= unit && i < len(units)-1 {
		f /= unit
		i++
	}
	if f >= 100 {
		return fmt.Sprintf("%.0f %s", f, units[i])
	}
	return fmt.Sprintf("%.1f %s", f, units[i])
}

// AtoiSafe — целое из строки без паники: мусор/пусто/переполнение → 0.
// Строгая семантика (strconv.Atoi): «12x» = 0, а не 12 — чтобы случайный
// хвост в пользовательском вводе не превращался в число.
func AtoiSafe(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 0 { // отрицательные не имеют смысла там, где используется
		return 0
	}
	return n
}

// NowUnix — текущее время в unix-секундах (единая точка для БД/API).
func NowUnix() int64 { return time.Now().Unix() }

// RandomHex — n случайных байт в hex (2n символов). Только crypto/rand:
// предсказуемые subID/uuid/seed недопустимы (E-1), поэтому при сбое паникуем.
func RandomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	return hex.EncodeToString(b)
}
