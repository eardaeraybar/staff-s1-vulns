package main

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// End of life: software and operating systems whose vendor no longer ships security updates.
// The tables are built in (no request leaves Staff for them) and cover what SentinelOne reports
// in our sites. A version missing from a table is treated as supported.

// EOLInfo says that one installed release is, or soon will be, out of vendor support.
type EOLInfo struct {
	Product string `json:"product"` // the release, e.g. "SQL Server 2016" or "Windows 10 Enterprise 22H2"
	Date    string `json:"date"`    // end of security updates (YYYY-MM-DD); empty when the vendor date is not in the table
	Approx  bool   `json:"approx,omitempty"`
	Status  string `json:"status"` // ended, soon
	Days    int    `json:"days"`   // days since the end (ended) or until it (soon)
	Note    string `json:"note,omitempty"`
}

// eolSoon is how far ahead an upcoming end of support is reported.
const eolSoon = 180

func eolAt(product, date, note string, approx bool, now time.Time) *EOLInfo {
	e := &EOLInfo{Product: product, Date: date, Approx: approx, Note: note, Status: "ended"}
	if date == "" {
		return e
	}
	t, err := time.Parse("2006-01-02", date)
	if err != nil {
		return nil
	}
	d := int(now.Sub(t).Hours() / 24)
	switch {
	case d >= 0:
		e.Days = d
	case -d <= eolSoon:
		e.Status, e.Days = "soon", -d
	default:
		return nil // supported for a while yet
	}
	return e
}

// ---------- software ----------

type eolRule struct {
	re     *regexp.Regexp
	skip   *regexp.Regexp
	cycle  func(name string, m []string) string // the release key in dates; default m[1]
	label  func(cycle string) string
	dates  map[string]string
	note   string
	approx bool
}

var (
	reVersionTok = regexp.MustCompile(`^\(?v?(\d+)\.(\d+)`)
	reFx4        = regexp.MustCompile(`(?:^|[\s-])4(?:\.\d+)*(?:$|[\s)])`)
)

// lastMajorMinor is "8.0" for "Microsoft Windows Desktop Runtime - 8.0.1.10001 (x64)".
func lastMajorMinor(name string) string {
	f := strings.Fields(name)
	for i := len(f) - 1; i >= 0; i-- {
		if m := reVersionTok.FindStringSubmatch(f[i]); m != nil {
			return m[1] + "." + m[2]
		}
	}
	return ""
}

var dotnetDates = map[string]string{
	"1.0": "2019-06-27", "1.1": "2019-06-27", "2.0": "2018-10-01", "2.1": "2021-08-21", "2.2": "2019-12-23",
	"3.0": "2020-03-03", "3.1": "2022-12-13", "5.0": "2022-05-10", "6.0": "2024-11-12", "7.0": "2024-05-14",
	"8.0": "2026-11-10", "9.0": "2026-11-10", "10.0": "2028-11-14",
}

var eolRules = []eolRule{
	{
		re:    regexp.MustCompile(`(?i)^Microsoft SQL Server (2005|2008 R2|2008|2012|2014|2016|2017|2019|2022)\b`),
		label: func(c string) string { return "SQL Server " + c },
		dates: map[string]string{"2005": "2016-04-12", "2008": "2019-07-09", "2008 R2": "2019-07-09", "2012": "2022-07-12",
			"2014": "2024-07-09", "2016": "2026-07-14", "2017": "2027-10-12", "2019": "2030-01-08"},
		note: "Upgrade to a supported SQL Server release, or cover it with Extended Security Updates.",
	},
	{
		re:    regexp.MustCompile(`(?i)^(?:Microsoft )?Office (?:(?:Professional Plus|Professional|Standard|Home and Business|Home and Student|Enterprise) )?(2003|2007|2010|2013|2016|2019|2021)\b`),
		label: func(c string) string { return "Office " + c },
		dates: map[string]string{"2003": "2014-04-08", "2007": "2017-10-10", "2010": "2020-10-13", "2013": "2023-04-11",
			"2016": "2025-10-14", "2019": "2025-10-14", "2021": "2026-10-13"},
		note: "Move to Microsoft 365 Apps or a supported Office release.",
	},
	{
		re:    regexp.MustCompile(`(?i)^(?:Microsoft )?Exchange Server (2010|2013|2016|2019)\b`),
		label: func(c string) string { return "Exchange Server " + c },
		dates: map[string]string{"2010": "2020-10-13", "2013": "2023-04-11", "2016": "2025-10-14", "2019": "2025-10-14"},
		note:  "Move to Exchange Server Subscription Edition or Exchange Online.",
	},
	{
		re:    regexp.MustCompile(`(?i)Visual C\+\+ (2005|2008|2010|2012|2013)\b`),
		label: func(c string) string { return "Visual C++ " + c + " Redistributable" },
		dates: map[string]string{"2005": "2016-04-12", "2008": "2018-04-10", "2010": "2020-07-14", "2012": "2023-01-10", "2013": "2024-04-09"},
		note:  "Remove it, or replace it with the current Visual C++ 2015–2022 Redistributable if an application needs it.",
	},
	{
		re:    regexp.MustCompile(`(?i)^(?:Microsoft )?Visual Studio (?:(?:Community|Professional|Enterprise|Premium|Ultimate|Shell|Express) )?(2005|2008|2010|2012|2013|2015|2017)\b`),
		skip:  regexp.MustCompile(`(?i)Tools for Office`),
		label: func(c string) string { return "Visual Studio " + c },
		dates: map[string]string{"2005": "2016-04-12", "2008": "2018-04-10", "2010": "2020-07-14", "2012": "2023-01-10",
			"2013": "2024-04-09", "2015": "2025-10-14", "2017": "2027-04-13"},
		note: "Upgrade to a supported Visual Studio release, or remove it.",
	},
	{
		// .NET Framework 4, 4.5, 4.5.1, 4.5.2, 4.6 and 4.6.1 (runtimes, SDKs and targeting packs).
		re: regexp.MustCompile(`(?i)\.NET Framework\b`),
		cycle: func(name string, _ []string) string {
			m := reFx4.FindString(name)
			if m == "" {
				return ""
			}
			p := strings.Split(strings.Trim(m, " -()"), ".")
			switch {
			case len(p) == 1 || p[1] == "0":
				return "4"
			case p[1] != "5" && p[1] != "6":
				return ""
			case len(p) >= 3 && (p[2] == "1" || p[2] == "2"):
				return "4." + p[1] + "." + p[2]
			}
			return "4." + p[1]
		},
		label: func(c string) string { return ".NET Framework " + c },
		dates: map[string]string{"4": "2016-01-12", "4.5": "2016-01-12", "4.5.1": "2016-01-12", "4.5.2": "2022-04-26", "4.6": "2022-04-26", "4.6.1": "2022-04-26"},
		note:  "Remove the old runtime, SDK or targeting pack; .NET Framework 4.8 or 4.8.1 is the supported line.",
	},
	{
		// .NET (Core): runtimes, ASP.NET Core, Desktop Runtime, Hosting Bundle, SDK.
		re:    regexp.MustCompile(`(?i)(\.NET Core|\.NET Runtime|ASP ?\.NET Core|Desktop Runtime|Server Hosting|^\.NET (?:x64|x86|SDK)|\.NET SDK)`),
		skip:  regexp.MustCompile(`(?i)\.NET Framework`),
		cycle: func(name string, _ []string) string { return lastMajorMinor(name) },
		label: func(c string) string {
			if c < "5" && len(c) == 3 {
				return ".NET Core " + c
			}
			return ".NET " + strings.TrimSuffix(c, ".0")
		},
		dates: dotnetDates,
		note:  "Update the application to a supported .NET release (LTS), then remove the old runtime.",
	},
	{
		re:    regexp.MustCompile(`(?i)^PowerShell\b.*?\s(7\.\d)\.\d`),
		label: func(c string) string { return "PowerShell " + c },
		dates: map[string]string{"7.0": "2022-12-03", "7.1": "2022-05-08", "7.2": "2024-11-08", "7.3": "2024-05-08", "7.4": "2026-11-10"},
		note:  "Update to a supported PowerShell 7 release.",
	},
	{
		re:    regexp.MustCompile(`^Python (\d+\.\d+)`),
		label: func(c string) string { return "Python " + c },
		dates: map[string]string{"2.7": "2020-01-01", "3.5": "2020-09-30", "3.6": "2021-12-23", "3.7": "2023-06-27",
			"3.8": "2024-10-07", "3.9": "2025-10-31", "3.10": "2026-10-31", "3.11": "2027-10-31"},
		note: "Move scripts to a supported Python release and remove the old interpreter.",
	},
	{
		re:    regexp.MustCompile(`(?i)^Node\.js (\d+)\.`),
		label: func(c string) string { return "Node.js " + c },
		dates: map[string]string{"10": "2021-04-30", "12": "2022-04-30", "14": "2023-04-30", "15": "2021-06-01", "16": "2023-09-11",
			"17": "2022-06-01", "18": "2025-04-30", "19": "2023-06-01", "20": "2026-04-30", "21": "2024-06-01", "23": "2025-06-01", "25": "2026-06-01"},
		note: "Update to a supported Node.js LTS release.",
	},
	{
		re: regexp.MustCompile(`(?i)^Apache Tomcat\b`),
		cycle: func(name string, _ []string) string {
			return lastMajorMinor(name)
		},
		label: func(c string) string { return "Apache Tomcat " + c },
		dates: map[string]string{"7.0": "2021-03-31", "8.0": "2018-06-30", "8.5": "2024-03-31", "10.0": "2022-10-31"},
		note:  "Move the application to Tomcat 9.0, 10.1 or 11.0.",
	},
	{
		re:    regexp.MustCompile(`(?i)^MySQL Server (\d+\.\d+)`),
		label: func(c string) string { return "MySQL Server " + c },
		dates: map[string]string{"5.5": "2018-12-31", "5.6": "2021-02-28", "5.7": "2023-10-31", "8.0": "2026-04-30"},
		note:  "Upgrade to MySQL 8.4 LTS.",
	},
	{
		re:    regexp.MustCompile(`(?i)^PostgreSQL (\d+(?:\.\d)?)\b`),
		label: func(c string) string { return "PostgreSQL " + c },
		dates: map[string]string{"9.5": "2021-02-11", "9.6": "2021-11-11", "10": "2022-11-10", "11": "2023-11-09",
			"12": "2024-11-21", "13": "2025-11-13", "14": "2026-11-12"},
		note: "Upgrade to a supported PostgreSQL major release.",
	},
	{
		re:    regexp.MustCompile(`(?i)^MongoDB (\d+\.\d+)\b`),
		label: func(c string) string { return "MongoDB " + c },
		dates: map[string]string{"4.0": "2022-04-30", "4.2": "2023-04-30", "4.4": "2024-02-29", "5.0": "2024-10-31", "6.0": "2025-07-31"},
		note:  "Upgrade to a supported MongoDB release.",
	},
	{
		re:    regexp.MustCompile(`(?i)^SAP GUI for Windows (?:64bit )?(7\.\d0)\b`),
		label: func(c string) string { return "SAP GUI for Windows " + c },
		// Older releases ended before 7.70; SAP Note 147519 has the exact dates.
		dates: map[string]string{"7.20": "", "7.30": "", "7.40": "", "7.50": "", "7.60": "", "7.70": "2024-04-09"},
		note:  "Move to SAP GUI for Windows 8.x.",
	},
	{
		re:    regexp.MustCompile(`(?i)^Microsoft Teams (classic\b|1\.\d)`),
		cycle: func(string, []string) string { return "classic" },
		label: func(string) string { return "Microsoft Teams classic" },
		dates: map[string]string{"classic": "2025-07-01"},
		note:  "Remove it; new Microsoft Teams replaces it.",
	},
	{
		re:    regexp.MustCompile(`(?i)^Microsoft Silverlight\b`),
		cycle: func(string, []string) string { return "all" },
		label: func(string) string { return "Microsoft Silverlight" },
		dates: map[string]string{"all": "2021-10-12"},
		note:  "Remove it.",
	},
	{
		re:    regexp.MustCompile(`(?i)^Adobe Flash\b`),
		cycle: func(string, []string) string { return "all" },
		label: func(string) string { return "Adobe Flash Player" },
		dates: map[string]string{"all": "2020-12-31"},
		note:  "Remove it.",
	},
	{
		re:    regexp.MustCompile(`(?i)^Internet Explorer\b`),
		cycle: func(string, []string) string { return "all" },
		label: func(string) string { return "Internet Explorer" },
		dates: map[string]string{"all": "2022-06-15"},
		note:  "Remove it; use Microsoft Edge (IE mode where needed).",
	},
}

// softwareEOL matches a SentinelOne application name against the table.
func softwareEOL(name string, now time.Time) *EOLInfo {
	for i := range eolRules {
		r := &eolRules[i]
		m := r.re.FindStringSubmatch(name)
		if m == nil || r.skip != nil && r.skip.MatchString(name) {
			continue
		}
		var c string
		if r.cycle != nil {
			c = r.cycle(name, m)
		} else if len(m) > 1 {
			c = m[1]
		}
		if r.label == nil || c == "" {
			continue
		}
		date, ok := r.dates[c]
		if !ok {
			// Case differences: "2008 r2" and the like.
			for k, v := range r.dates {
				if strings.EqualFold(k, c) {
					c, date, ok = k, v, true
					break
				}
			}
		}
		if !ok {
			return nil // a release the table does not list is supported
		}
		return eolAt(r.label(c), date, r.note, r.approx, now)
	}
	return nil
}

// ---------- operating systems ----------

var (
	reWinServer = regexp.MustCompile(`(?i)^Windows Server (2003|2008|2012|2016|2019|2022|2025)( R2)?\b`)
	reWinClient = regexp.MustCompile(`(?i)^Windows (10|11)\s+(.*?)\s*(\d{5})\b`)
	reMac       = regexp.MustCompile(`^macOS (\d+)\.`)
	reUbuntu    = regexp.MustCompile(`(?i)Ubuntu (\d+\.\d+)`)
	reRHEL      = regexp.MustCompile(`(?i)Red Hat Enterprise.*?release (\d+)`)
	reOracle    = regexp.MustCompile(`(?i)Oracle (?:Linux )?Server release (\d+)`)
	reCentOS    = regexp.MustCompile(`(?i)CentOS.*?release (\d+)`)
	reSLES      = regexp.MustCompile(`(?i)SUSE (?:Linux )?Enterprise Server (\d+)(?: SP(\d+))?`)
	reDebian    = regexp.MustCompile(`(?i)Debian GNU/(?:Linux )?(\d+)`)
)

var winServerDates = map[string]string{"2003": "2015-07-14", "2008": "2020-01-14", "2008 R2": "2020-01-14", "2012": "2023-10-10",
	"2012 R2": "2023-10-10", "2016": "2027-01-12", "2019": "2029-01-09", "2022": "2031-10-14", "2025": "2034-10-10"}

// Windows 10 and 11 feature updates by build: [Enterprise/Education, Home/Pro] end of servicing.
var winBuilds = map[string]struct {
	ver, ent, pro string
}{
	"10240": {"1507", "2017-05-09", "2017-05-09"}, "10586": {"1511", "2017-10-10", "2017-10-10"},
	"14393": {"1607", "2019-04-09", "2018-04-10"}, "15063": {"1703", "2019-10-08", "2018-10-09"},
	"16299": {"1709", "2020-10-13", "2019-04-09"}, "17134": {"1803", "2021-05-11", "2019-11-12"},
	"17763": {"1809", "2021-05-11", "2020-11-10"}, "18362": {"1903", "2020-12-08", "2020-12-08"},
	"18363": {"1909", "2022-05-10", "2021-05-11"}, "19041": {"2004", "2021-12-14", "2021-12-14"},
	"19042": {"20H2", "2023-05-09", "2022-05-10"}, "19043": {"21H1", "2022-12-13", "2022-12-13"},
	"19044": {"21H2", "2024-06-11", "2023-06-13"}, "19045": {"22H2", "2025-10-14", "2025-10-14"},
	"22000": {"21H2", "2024-10-08", "2023-10-10"}, "22621": {"22H2", "2025-10-14", "2024-10-08"},
	"22631": {"23H2", "2026-11-10", "2025-11-11"}, "26100": {"24H2", "2027-10-12", "2026-10-13"},
	"26200": {"25H2", "2028-10-10", "2027-10-12"},
}

// Long-term servicing releases by build: [Enterprise LTSC, IoT Enterprise LTSC].
var winLTSC = map[string]struct {
	name, ent, iot string
}{
	"10240": {"LTSB 2015", "2025-10-14", "2025-10-14"},
	"14393": {"LTSB 2016", "2026-10-13", "2026-10-13"},
	"17763": {"LTSC 2019", "2029-01-09", "2029-01-09"},
	"19044": {"LTSC 2021", "2027-01-12", "2032-01-13"},
	"26100": {"LTSC 2024", "2029-10-09", "2034-10-10"},
}

var (
	macDates    = map[string]string{"10": "2020-09-01", "11": "2023-09-26", "12": "2024-09-16", "13": "2025-09-15", "14": "2026-09-15"}
	ubuntuDates = map[string]string{"14.04": "2019-04-30", "16.04": "2021-04-30", "18.04": "2023-05-31", "20.04": "2025-05-31",
		"22.04": "2027-04-30", "23.04": "2024-01-25", "23.10": "2024-07-11", "24.10": "2025-07-10", "25.04": "2026-01-15"}
	rhelDates   = map[string]string{"5": "2017-03-31", "6": "2020-11-30", "7": "2024-06-30"}
	oracleDates = map[string]string{"5": "2017-06-30", "6": "2021-03-01", "7": "2024-12-31"}
	centosDates = map[string]string{"6": "2020-11-30", "7": "2024-06-30", "8": "2021-12-31"}
	slesDates   = map[string]string{"12 SP4": "2020-06-30", "12 SP5": "2024-10-31", "15": "2019-12-31", "15 SP1": "2021-01-31",
		"15 SP2": "2021-12-31", "15 SP3": "2022-12-31", "15 SP4": "2023-12-31", "15 SP5": "2024-12-31", "15 SP6": "2025-12-31"}
	debianDates = map[string]string{"8": "2020-06-30", "9": "2022-06-30", "10": "2024-06-30", "11": "2026-08-31"}
)

// osEOL reads the operating system string SentinelOne reports for an endpoint.
func osEOL(os string, now time.Time) *EOLInfo {
	os = strings.TrimSpace(os)
	at := func(product string, dates map[string]string, key, note string, approx bool) *EOLInfo {
		d, ok := dates[key]
		if !ok {
			return nil
		}
		return eolAt(product, d, note, approx, now)
	}
	if m := reWinServer.FindStringSubmatch(os); m != nil {
		k := m[1] + strings.ToUpper(m[2])
		return at("Windows Server "+k, winServerDates, k, "Upgrade the server, or cover it with Extended Security Updates.", false)
	}
	if m := reWinClient.FindStringSubmatch(os); m != nil {
		major, edition, build := m[1], strings.ToLower(m[2]), m[3]
		if strings.Contains(edition, "ltsc") || strings.Contains(edition, "ltsb") {
			l, ok := winLTSC[build]
			if !ok {
				return nil
			}
			date := l.ent
			name := "Windows " + major + " Enterprise " + l.name
			if strings.Contains(edition, "iot") {
				date, name = l.iot, "Windows "+major+" IoT Enterprise "+l.name
			}
			return eolAt(name, date, "Move to a supported LTSC release or to Windows 11.", false, now)
		}
		b, ok := winBuilds[build]
		if !ok {
			return nil
		}
		ent := strings.Contains(edition, "enterprise") || strings.Contains(edition, "education")
		date, ed := b.pro, "Pro/Home"
		if ent {
			date, ed = b.ent, "Enterprise"
		}
		note := "Install a supported feature update."
		if major == "10" && date == "2025-10-14" {
			note = "Upgrade to Windows 11, or cover it with Windows 10 Extended Security Updates."
		}
		return eolAt("Windows "+major+" "+ed+" "+b.ver, date, note, false, now)
	}
	if m := reMac.FindStringSubmatch(os); m != nil {
		return at("macOS "+m[1], macDates, m[1], "Apple patches only the three newest macOS releases; upgrade macOS.", true)
	}
	if m := reUbuntu.FindStringSubmatch(os); m != nil {
		return at("Ubuntu "+m[1], ubuntuDates, m[1], "Upgrade the release; Ubuntu Pro (ESM) can extend security updates for LTS releases.", false)
	}
	if m := reRHEL.FindStringSubmatch(os); m != nil {
		return at("Red Hat Enterprise Linux "+m[1], rhelDates, m[1], "Upgrade the release, or cover it with Red Hat Extended Life-cycle Support.", false)
	}
	if m := reOracle.FindStringSubmatch(os); m != nil {
		return at("Oracle Linux "+m[1], oracleDates, m[1], "Upgrade the release, or cover it with Oracle Extended Support.", false)
	}
	if m := reCentOS.FindStringSubmatch(os); m != nil {
		return at("CentOS "+m[1], centosDates, m[1], "Move to a supported distribution.", false)
	}
	if m := reSLES.FindStringSubmatch(os); m != nil {
		k := m[1]
		if m[2] != "" {
			k += " SP" + m[2]
		}
		return at("SUSE Linux Enterprise Server "+k, slesDates, k, "Move to a supported service pack, or cover it with SUSE LTSS.", false)
	}
	if m := reDebian.FindStringSubmatch(os); m != nil {
		return at("Debian "+m[1], debianDates, m[1], "Upgrade to a supported Debian release.", false)
	}
	return nil
}

// osFamily is a short grouping of an OS string for filters: "Windows 11", "Windows Server 2022",
// "Ubuntu 24.04", "macOS 26".
func osFamily(os string) string {
	switch {
	case reWinServer.MatchString(os):
		m := reWinServer.FindStringSubmatch(os)
		return "Windows Server " + m[1] + strings.ToUpper(m[2])
	case reWinClient.MatchString(os):
		return "Windows " + reWinClient.FindStringSubmatch(os)[1]
	case reMac.MatchString(os):
		return "macOS " + reMac.FindStringSubmatch(os)[1]
	case reUbuntu.MatchString(os):
		return "Ubuntu " + reUbuntu.FindStringSubmatch(os)[1]
	case reRHEL.MatchString(os):
		return "Red Hat Enterprise Linux " + reRHEL.FindStringSubmatch(os)[1]
	case reOracle.MatchString(os):
		return "Oracle Linux " + reOracle.FindStringSubmatch(os)[1]
	case reCentOS.MatchString(os):
		return "CentOS " + reCentOS.FindStringSubmatch(os)[1]
	case reSLES.MatchString(os):
		return "SUSE Linux Enterprise Server " + reSLES.FindStringSubmatch(os)[1]
	case reDebian.MatchString(os):
		return "Debian " + reDebian.FindStringSubmatch(os)[1]
	}
	if f := strings.Fields(os); len(f) > 0 {
		if f[0] == "Linux" && len(f) > 1 {
			return f[1]
		}
		return f[0]
	}
	return "Unknown"
}

func eolDays(e *EOLInfo) string {
	if e == nil {
		return ""
	}
	if e.Status == "soon" {
		return "ends in " + strconv.Itoa(e.Days) + " days"
	}
	if e.Date == "" {
		return "ended"
	}
	return "ended " + e.Date
}
