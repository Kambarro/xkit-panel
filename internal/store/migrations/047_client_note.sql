-- Комментарий к клиенту (как note у нод): свободный текст для заметок владельца.
ALTER TABLE clients ADD COLUMN note TEXT NOT NULL DEFAULT '';