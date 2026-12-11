package tui

import tea "charm.land/bubbletea/v2"

type Options struct {
	ConfigPath string
	DataDir    string
}

func Run(options ...Options) error {
	opts := Options{}
	if len(options) > 0 {
		opts = options[0]
	}
	_, err := tea.NewProgram(newModel(opts)).Run()
	return err
}
