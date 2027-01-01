// Package store 封装 SQLite 持久化（纯 Go 驱动 modernc.org/sqlite）。
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite" // 纯 Go SQLite 驱动

	"netpulse/internal/model"
)

// Store 数据库访问层
type Store struct {
	db *sql.DB
}

// Open 打开（或创建）数据库并完成建表
func Open(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// 单连接避免 SQLite 写锁竞争
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close 关闭数据库
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS probe_results (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts INTEGER NOT NULL,
			target_id TEXT NOT NULL,
			target_name TEXT NOT NULL DEFAULT '',
			url TEXT NOT NULL DEFAULT '',
			region TEXT NOT NULL DEFAULT '',
			dns_ms REAL NOT NULL DEFAULT 0,
			tcp_ms REAL NOT NULL DEFAULT 0,
			tls_ms REAL NOT NULL DEFAULT 0,
			ttfb_ms REAL NOT NULL DEFAULT 0,
			total_ms REAL NOT NULL DEFAULT 0,
			remote_ip TEXT NOT NULL DEFAULT '',
			is_fake_ip INTEGER NOT NULL DEFAULT 0,
			http_status INTEGER NOT NULL DEFAULT 0,
			success INTEGER NOT NULL DEFAULT 0,
			error_type TEXT NOT NULL DEFAULT '',
			error_msg TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_probe_target_ts ON probe_results(target_id, ts)`,
		`CREATE INDEX IF NOT EXISTS idx_probe_ts ON probe_results(ts)`,
		`CREATE TABLE IF NOT EXISTS gateway_pings (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts INTEGER NOT NULL,
			ip TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT '',
			sent INTEGER NOT NULL DEFAULT 0,
			received INTEGER NOT NULL DEFAULT 0,
			loss_pct REAL NOT NULL DEFAULT 0,
			min_ms REAL NOT NULL DEFAULT 0,
			avg_ms REAL NOT NULL DEFAULT 0,
			max_ms REAL NOT NULL DEFAULT 0,
			jitter_ms REAL NOT NULL DEFAULT 0,
			ok INTEGER NOT NULL DEFAULT 0,
			error TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ping_ip_ts ON gateway_pings(ip, ts)`,
		`CREATE TABLE IF NOT EXISTS diagnostic_reports (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts INTEGER NOT NULL,
			trigger TEXT NOT NULL DEFAULT '',
			mode TEXT NOT NULL DEFAULT '',
			target_name TEXT NOT NULL DEFAULT '',
			target_url TEXT NOT NULL DEFAULT '',
			domain TEXT NOT NULL DEFAULT '',
			target_ip TEXT NOT NULL DEFAULT '',
			duration_ms INTEGER NOT NULL DEFAULT 0,
			fault_model TEXT NOT NULL DEFAULT '',
			title TEXT NOT NULL DEFAULT '',
			severity TEXT NOT NULL DEFAULT '',
			confidence REAL NOT NULL DEFAULT 0,
			conclusion_json TEXT NOT NULL DEFAULT '{}',
			stages_json TEXT NOT NULL DEFAULT '[]',
			llm_analysis TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_reports_ts ON diagnostic_reports(ts)`,
		`CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	return nil
}

// InsertProbe 写入一条拨测结果并回填 ID
func (s *Store) InsertProbe(ctx context.Context, r *model.ProbeResult) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO probe_results
		(ts, target_id, target_name, url, region, dns_ms, tcp_ms, tls_ms, ttfb_ms, total_ms,
		 remote_ip, is_fake_ip, http_status, success, error_type, error_msg)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.TS, r.TargetID, r.TargetName, r.URL, r.Region, r.DNSMS, r.TCPMS, r.TLSMS, r.TTFBMS, r.TotalMS,
		r.RemoteIP, boolInt(r.IsFakeIP), r.HTTPStatus, boolInt(r.Success), r.ErrorType, r.ErrorMsg)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err == nil {
		r.ID = id
	}
	return nil
}

const probeCols = `id, ts, target_id, target_name, url, region, dns_ms, tcp_ms, tls_ms, ttfb_ms, total_ms,
	remote_ip, is_fake_ip, http_status, success, error_type, error_msg`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanProbe(sc rowScanner) (model.ProbeResult, error) {
	var r model.ProbeResult
	var fake, ok int
	err := sc.Scan(&r.ID, &r.TS, &r.TargetID, &r.TargetName, &r.URL, &r.Region, &r.DNSMS, &r.TCPMS, &r.TLSMS,
		&r.TTFBMS, &r.TotalMS, &r.RemoteIP, &fake, &r.HTTPStatus, &ok, &r.ErrorType, &r.ErrorMsg)
	r.IsFakeIP = fake != 0
	r.Success = ok != 0
	return r, err
}

// LatestProbes 返回每个目标最近一次拨测结果
func (s *Store) LatestProbes(ctx context.Context) (map[string]model.ProbeResult, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+probeCols+` FROM probe_results
		WHERE id IN (SELECT MAX(id) FROM probe_results GROUP BY target_id)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]model.ProbeResult{}
	for rows.Next() {
		r, err := scanProbe(rows)
		if err != nil {
			return nil, err
		}
		out[r.TargetID] = r
	}
	return out, rows.Err()
}

// RecentProbes 返回目标最近的 n 条结果（时间正序）
func (s *Store) RecentProbes(ctx context.Context, targetID string, limit int) ([]model.ProbeResult, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+probeCols+` FROM probe_results
		WHERE target_id = ? ORDER BY ts DESC, id DESC LIMIT ?`, targetID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.ProbeResult, 0, limit)
	for rows.Next() {
		r, err := scanProbe(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	// 反转为时间正序
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}

// Series 返回指定目标在时间窗内的聚合序列（bucketMS 为毫秒聚合桶宽度）
func (s *Store) Series(ctx context.Context, targetID string, fromTS, toTS int64, bucketMS int64) ([]model.SeriesPoint, error) {
	if bucketMS <= 0 {
		bucketMS = 60000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT (ts / ?) * ? AS bucket,
			AVG(total_ms) AS avg_total, MAX(total_ms) AS max_total, AVG(dns_ms) AS avg_dns, AVG(tcp_ms) AS avg_tcp,
			SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END) AS succ, COUNT(*) AS total
		FROM probe_results
		WHERE target_id = ? AND ts >= ? AND ts <= ?
		GROUP BY bucket ORDER BY bucket`, bucketMS, bucketMS, targetID, fromTS, toTS)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.SeriesPoint{}
	for rows.Next() {
		var p model.SeriesPoint
		if err := rows.Scan(&p.TS, &p.AvgTotal, &p.MaxTotal, &p.AvgDNS, &p.AvgTCP, &p.Success, &p.Total); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Availability 统计时间窗内可用率
type Availability struct {
	Total      int     `json:"total"`
	Success    int     `json:"success"`
	Percent    float64 `json:"percent"`
	AvgTotalMS float64 `json:"avgTotalMs"`
}

// Availability 返回目标在 since 之后的可用率
func (s *Store) Availability(ctx context.Context, targetID string, since int64) (Availability, error) {
	var a Availability
	var avg sql.NullFloat64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(success),0), AVG(total_ms)
		FROM probe_results WHERE target_id = ? AND ts >= ?`, targetID, since).Scan(&a.Total, &a.Success, &avg)
	if err != nil {
		return a, err
	}
	if a.Total > 0 {
		a.Percent = float64(a.Success) / float64(a.Total) * 100
	}
	if avg.Valid {
		a.AvgTotalMS = avg.Float64
	}
	return a, nil
}

// InsertPing 写入网关 Ping 结果
func (s *Store) InsertPing(ctx context.Context, p *model.GatewayPing) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO gateway_pings
		(ts, ip, role, sent, received, loss_pct, min_ms, avg_ms, max_ms, jitter_ms, ok, error)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.TS, p.IP, p.Role, p.Sent, p.Received, p.LossPct, p.MinMS, p.AvgMS, p.MaxMS, p.JitterMS, boolInt(p.OK), p.Error)
	if err != nil {
		return err
	}
	if id, err := res.LastInsertId(); err == nil {
		p.ID = id
	}
	return nil
}

// LatestPings 返回每个 IP 最近的 Ping 结果
func (s *Store) LatestPings(ctx context.Context) ([]model.GatewayPing, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, ts, ip, role, sent, received, loss_pct, min_ms, avg_ms, max_ms, jitter_ms, ok, error
		FROM gateway_pings WHERE id IN (SELECT MAX(id) FROM gateway_pings GROUP BY ip) ORDER BY role, ip`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.GatewayPing{}
	for rows.Next() {
		var p model.GatewayPing
		var ok int
		if err := rows.Scan(&p.ID, &p.TS, &p.IP, &p.Role, &p.Sent, &p.Received, &p.LossPct, &p.MinMS, &p.AvgMS, &p.MaxMS, &p.JitterMS, &ok, &p.Error); err != nil {
			return nil, err
		}
		p.OK = ok != 0
		out = append(out, p)
	}
	return out, rows.Err()
}

// InsertReport 保存诊断报告并回填 ID
func (s *Store) InsertReport(ctx context.Context, r *model.DiagnosticReport) error {
	concl, err := json.Marshal(r.Conclusion)
	if err != nil {
		return err
	}
	stages, err := json.Marshal(r.Stages)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO diagnostic_reports
		(ts, trigger, mode, target_name, target_url, domain, target_ip, duration_ms, fault_model, title, severity, confidence, conclusion_json, stages_json, llm_analysis)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.TS, r.Trigger, r.Mode, r.TargetName, r.TargetURL, r.Domain, r.TargetIP, r.DurationMS,
		r.Conclusion.FaultModel, r.Conclusion.Title, r.Conclusion.Severity, r.Conclusion.Confidence,
		string(concl), string(stages), r.LLMAnalysis)
	if err != nil {
		return err
	}
	if id, err := res.LastInsertId(); err == nil {
		r.ID = id
	}
	return nil
}

// UpdateReportLLM 保存 AI 深度解读结果
func (s *Store) UpdateReportLLM(ctx context.Context, id int64, analysis string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE diagnostic_reports SET llm_analysis = ? WHERE id = ?`, analysis, id)
	return err
}

// ErrNotFound 记录不存在
var ErrNotFound = errors.New("record not found")

// GetReport 读取单份完整报告
func (s *Store) GetReport(ctx context.Context, id int64) (*model.DiagnosticReport, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, ts, trigger, mode, target_name, target_url, domain, target_ip, duration_ms,
		conclusion_json, stages_json, llm_analysis FROM diagnostic_reports WHERE id = ?`, id)
	r := &model.DiagnosticReport{}
	var concl, stages string
	if err := row.Scan(&r.ID, &r.TS, &r.Trigger, &r.Mode, &r.TargetName, &r.TargetURL, &r.Domain, &r.TargetIP,
		&r.DurationMS, &concl, &stages, &r.LLMAnalysis); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(concl), &r.Conclusion)
	_ = json.Unmarshal([]byte(stages), &r.Stages)
	return r, nil
}

// ListReports 返回报告列表（不含阶段明细数据）
func (s *Store) ListReports(ctx context.Context, limit int) ([]model.DiagnosticReport, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, ts, trigger, mode, target_name, target_url, domain, target_ip, duration_ms,
		conclusion_json, llm_analysis FROM diagnostic_reports ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.DiagnosticReport{}
	for rows.Next() {
		r := model.DiagnosticReport{}
		var concl string
		if err := rows.Scan(&r.ID, &r.TS, &r.Trigger, &r.Mode, &r.TargetName, &r.TargetURL, &r.Domain, &r.TargetIP,
			&r.DurationMS, &concl, &r.LLMAnalysis); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(concl), &r.Conclusion)
		out = append(out, r)
	}
	return out, rows.Err()
}

// PruneProbes 删除 beforeTS 之前的拨测记录
func (s *Store) PruneProbes(ctx context.Context, beforeTS int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM probe_results WHERE ts < ?`, beforeTS)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PrunePings 删除 beforeTS 之前的 Ping 记录
func (s *Store) PrunePings(ctx context.Context, beforeTS int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM gateway_pings WHERE ts < ?`, beforeTS)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneReports 仅保留最近 keep 份诊断报告
func (s *Store) PruneReports(ctx context.Context, keep int) (int64, error) {
	if keep < 1 {
		keep = 100
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM diagnostic_reports
		WHERE id NOT IN (SELECT id FROM diagnostic_reports ORDER BY id DESC LIMIT ?)`, keep)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// GetSetting 读取 KV 配置
func (s *Store) GetSetting(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetSetting 写入 KV 配置
func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key, value, updated_at) VALUES (?,?,?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, time.Now().UnixMilli())
	return err
}

// Ping 检测数据库可用性
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
