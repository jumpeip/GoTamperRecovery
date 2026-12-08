package main

import "fmt"

type Greeter interface{ Greet() string }
type en struct{ name string }

func (e en) Greet() string { return "hello " + e.name }

func main() {
	var g Greeter = en{"world"}
	fmt.Println(g.Greet())
}
