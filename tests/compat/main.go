package main

import (
	"context"
	"log"
	"os"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
)

func main() {
	if os.Args[4] == "cdp" {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		b, err := chromedp.NewBrowser(ctx, os.Args[1])
		if err != nil {
			log.Fatal(err)
		}
		targets, err := target.GetTargets().Do(cdp.WithExecutor(ctx, b))
		if err != nil {
			log.Fatal(err)
		}
		for _, t := range targets {
			if string(t.TargetID) == os.Args[3] && t.Title == os.Args[2] {
				return
			}
		}
		log.Fatal("target missing or wrong title")
	}
	alloc, cancel := chromedp.NewRemoteAllocator(context.Background(), os.Args[1])
	defer cancel()
	ctx, closeTab := chromedp.NewContext(alloc, chromedp.WithTargetID(target.ID(os.Args[3])))
	defer closeTab()
	ctx, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	var title string
	if err := chromedp.Run(ctx, chromedp.Evaluate("document.title", &title)); err != nil {
		log.Fatal(err)
	}
	if title != os.Args[2] {
		log.Fatal("wrong title")
	}
	base := os.Args[5]
	var added, address, next string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(base+"/shop"),
		chromedp.Click("#add", chromedp.ByQuery),
		chromedp.Text("#late", &added, chromedp.ByQuery),
		chromedp.SendKeys("#q", "usb hub\r", chromedp.ByQuery),
		chromedp.WaitVisible("#found", chromedp.ByQuery),
		chromedp.Location(&address),
		chromedp.NavigateBack(),
		chromedp.Click("#below", chromedp.ByQuery),
		chromedp.WaitVisible("#next", chromedp.ByQuery),
		chromedp.Title(&next),
	); err != nil {
		log.Fatal(err)
	}
	if added != "Added" || address != base+"/find?q=usb+hub" || next != "Next" {
		log.Fatal("wrong result: ", added, " ", address, " ", next)
	}
}
