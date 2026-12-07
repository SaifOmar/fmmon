package desktop

type Page int

const (
	PageDevices Page = iota
	PageActivity
	PageRules
	PageSettings
)

func (p Page) Path() string {
	switch p {
	case PageDevices:
		return "/devices"
	case PageActivity:
		return "/activity"
	case PageRules:
		return "/rules"
	case PageSettings:
		return "/settings"
	default:
		return "/devices"
	}
}

func (p Page) Title() string {
	switch p {
	case PageDevices:
		return "Devices"
	case PageActivity:
		return "Activity"
	case PageRules:
		return "Rules"
	case PageSettings:
		return "Settings"
	default:
		return "Devices"
	}
}

func pageFromPath(path string) Page {
	switch path {
	case "/activity":
		return PageActivity
	case "/rules":
		return PageRules
	case "/settings":
		return PageSettings
	default:
		return PageDevices
	}
}
