package clean

type digest struct{}

func (digest) New() string { return "label" }

func label(makeLabel func() string) string { return makeLabel() }

func Label(d digest) string { return label(d.New) }
