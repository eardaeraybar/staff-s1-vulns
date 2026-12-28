package main

import (
	"context"
	"log"
	"sync"
	"time"
)

type syncFunc func(ctx context.Context, c *Client, s *Store, cfg Config, progress func(string)) (string, error)

// Job is one data source on its own schedule.
type Job struct {
	Name  string        `json:"name"`
	Label string        `json:"label"`
	Every time.Duration `json:"-"`
	run   syncFunc

	mu       sync.Mutex
	Running  bool      `json:"running"`
	Progress string    `json:"progress,omitempty"`
	LastRun  time.Time `json:"last_run"`
	LastOK   time.Time `json:"last_ok"`
	Result   string    `json:"result,omitempty"`
	Err      string    `json:"error,omitempty"`
	kick     chan struct{}
}

type JobStatus struct {
	Name     string    `json:"name"`
	Label    string    `json:"label"`
	Every    string    `json:"every"`
	Running  bool      `json:"running"`
	Progress string    `json:"progress,omitempty"`
	LastRun  time.Time `json:"last_run"`
	LastOK   time.Time `json:"last_ok"`
	Result   string    `json:"result,omitempty"`
	Err      string    `json:"error,omitempty"`
	EveryMin int       `json:"every_minutes"`
	NextRun  time.Time `json:"next_run"`
}

func (j *Job) Status() JobStatus {
	j.mu.Lock()
	defer j.mu.Unlock()
	next := time.Time{}
	if !j.LastRun.IsZero() && !j.Running {
		next = j.LastRun.Add(j.Every)
		if j.Err != "" {
			next = j.LastRun.Add(15 * time.Minute) // errors retry sooner
		}
	}
	return JobStatus{j.Name, j.Label, j.Every.String(), j.Running, j.Progress, j.LastRun, j.LastOK, j.Result, j.Err, int(j.Every.Minutes()), next}
}

type Syncer struct {
	c    *Client
	s    *Store
	cfg  Config
	Jobs []*Job
	ssvc func(string) *SSVC // SSVC already read, for the daily trend
}

func NewSyncer(c *Client, s *Store, cfg Config) *Syncer {
	mk := func(name, label string, every int, f syncFunc) *Job {
		return &Job{Name: name, Label: label, Every: minutes(every), run: f, kick: make(chan struct{}, 1)}
	}
	y := &Syncer{c: c, s: s, cfg: cfg}
	if cfg.SentinelOne.Enabled() {
		y.Jobs = append(y.Jobs, mk("s1", "SentinelOne Application Risk", cfg.SentinelOne.EveryMinutes, syncS1))
	}
	y.Jobs = append(y.Jobs,
		mk("kev", "CISA KEV", cfg.Every.KEV, syncKEV),
		mk("epss", "FIRST EPSS", cfg.Every.EPSS, syncEPSS))
	return y
}

func (y *Syncer) Job(name string) *Job {
	for _, j := range y.Jobs {
		if j.Name == name {
			return j
		}
	}
	return nil
}

// RunOnce runs one job now and saves the store if it succeeded.
func (y *Syncer) RunOnce(ctx context.Context, j *Job) error {
	j.mu.Lock()
	if j.Running {
		j.mu.Unlock()
		return nil
	}
	j.Running, j.Progress, j.LastRun = true, "starting", time.Now()
	j.mu.Unlock()
	res, err := j.run(ctx, y.c, y.s, y.cfg, func(p string) {
		j.mu.Lock()
		j.Progress = p
		j.mu.Unlock()
	})
	if err == nil {
		ssvc := y.ssvc
		if ssvc == nil {
			ssvc = func(string) *SSVC { return nil }
		}
		y.s.recordDay(y.cfg, ssvc)
	}
	// Save even after an error: resumable sources record their progress as they go.
	if serr := y.s.Save(); serr != nil && err == nil {
		err = serr
	}
	j.mu.Lock()
	j.Running, j.Progress = false, ""
	if err != nil {
		j.Err = err.Error()
		log.Printf("sync %s: %v", j.Name, err)
	} else {
		j.Err, j.Result, j.LastOK = "", res, time.Now()
		log.Printf("sync %s: %s", j.Name, res)
	}
	j.mu.Unlock()
	return err
}

// Start runs every job on its own loop until ctx ends. Kick a job to run it early.
func (y *Syncer) Start(ctx context.Context) {
	for _, j := range y.Jobs {
		go func(j *Job) {
			for {
				y.RunOnce(ctx, j)
				wait := j.Every
				if j.Status().Err != "" {
					wait = min(wait, 15*time.Minute)
				}
				t := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-j.kick:
					t.Stop()
				case <-t.C:
				}
			}
		}(j)
	}
}

func (j *Job) Kick() {
	select {
	case j.kick <- struct{}{}:
	default:
	}
}
