package clean

type Counter struct {
	val int
}

func (c *Counter) Add(n int) int {
	c.val += n
	return c.val
}
