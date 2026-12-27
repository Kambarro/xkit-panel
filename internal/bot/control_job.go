package bot

import (
	"context"
	"crypto/rand"
	"strconv"
	"strings"
	"time"
)

// One admin, one operation. Workers never send messages to a stale chat or
// overwrite a newer menu. A status button only reads this exact job.
type controlStep struct {
	label string
	write bool
	run   func(context.Context) controlView
}
type controlJob struct {
	key    string
	until  time.Time
	cancel context.CancelFunc
	write  bool
	view   controlView
}

func (j *controlJob) expired() bool { return j.cancel == nil && time.Now().After(j.until) }
func (j *controlJob) page() controlView {
	v := j.view
	v.rows = append([][][2]string(nil), v.rows...)
	if j.cancel != nil {
		v.button("Проверить результат", "op:status:"+j.key)
	}
	for i, c := range v.choices {
		v.button(c.label, "op:next:"+j.key+":"+strconv.Itoa(i))
	}
	if !j.write && (j.cancel != nil || len(v.choices) > 0) {
		v.button("Отменить", "op:cancel:"+j.key)
	}
	return v
}
func (b *Bot) controlOffer(v controlView) controlView {
	b.controlMu.Lock()
	defer b.controlMu.Unlock()
	if j := b.operation; j != nil && j.cancel != nil {
		return j.page()
	}
	b.operation = &controlJob{key: rand.Text(), until: time.Now().Add(5 * time.Minute), view: v}
	return b.operation.page()
}
func (b *Bot) controlContinue(ctx context.Context, kind, arg string) controlView {
	b.controlMu.Lock()
	defer b.controlMu.Unlock()
	key, number, _ := strings.Cut(arg, ":")
	j := b.operation
	if j == nil || key != j.key || j.expired() || ctx.Err() != nil {
		return controlView{}
	}
	if kind == "cancel" && !j.write {
		if j.cancel != nil {
			j.cancel()
		}
		b.operation = nil
		return controlView{text: "Отменено."}
	}
	if kind == "status" || j.cancel != nil {
		return j.page()
	}
	i, err := strconv.Atoi(number)
	if kind != "next" || err != nil || i < 0 || i >= len(j.view.choices) {
		return controlView{}
	}
	return b.controlStartLocked(ctx, j.view.choices[i])
}
func (b *Bot) controlStartLocked(parent context.Context, step controlStep) controlView {
	if j := b.operation; j != nil && j.cancel != nil {
		return j.page()
	}
	ctx, stop := context.WithTimeout(parent, 9*time.Minute)
	j := &controlJob{key: rand.Text(), cancel: stop, write: step.write, view: controlView{text: esc(step.label) + " · выполняется…"}}
	b.operation = j
	b.wg.Go(func() {
		var out controlView
		defer func() {
			if recover() != nil || ctx.Err() != nil || out.text == "" {
				out = controlView{text: "Результат не подтверждён. Проверьте состояние в панели."}
			}
			stop()
			b.controlMu.Lock()
			defer b.controlMu.Unlock()
			if b.operation == j {
				j.view = out
				j.cancel = nil
				j.until = time.Now().Add(5 * time.Minute)
			}
		}()
		if ctx.Err() == nil {
			out = step.run(ctx)
		}
	})
	return j.page()
}
