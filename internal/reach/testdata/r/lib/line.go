package lib

//line x.go:1
func lineA() { inLineA() }

//line x.go:1
func lineB() { inLineB() }

func inLineA() {}

func inLineB() {}

// LineA calls lineA, not lineB.
func LineA() { lineA() }
