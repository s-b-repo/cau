//go:build windows

package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/s-b-repo/cau/internal/dbusnotify"
	"github.com/s-b-repo/cau/internal/nativecmd"
)

type platformNotifier interface {
	notify(dbusnotify.Notification) (uint32, error)
	markupSupport() bool
	close()
}

type windowsNotifier struct {
	seq atomic.Uint32
}

func newPlatformNotifier() (platformNotifier, error) {
	return &windowsNotifier{}, nil
}

func (*windowsNotifier) markupSupport() bool { return false }
func (*windowsNotifier) close()              {}

// windowsToastScript decodes Base64-encoded UTF-8 title and body and emits a
// native Windows Toast notification via WinRT, with XML escaping so untrusted
// filenames can never inject XML or PowerShell syntax.
func windowsToastScript(title, body string) string {
	t := base64.StdEncoding.EncodeToString([]byte(title))
	b := base64.StdEncoding.EncodeToString([]byte(body))
	return fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$title = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('%s'))
$body  = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('%s'))
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>')
$texts = $xml.GetElementsByTagName('text')
$texts.Item(0).AppendChild($xml.CreateTextNode($title)) | Out-Null
$texts.Item(1).AppendChild($xml.CreateTextNode($body)) | Out-Null
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
$notifier = $null
if (Test-Path -LiteralPath 'HKCU:\Software\Classes\AppUserModelId\CAU EDR') {
    $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('CAU EDR')
} else {
    $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe')
}
$notifier.Show($toast)
`, t, b)
}

func (w *windowsNotifier) notify(n dbusnotify.Notification) (uint32, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second) // audit:ok bounded per-notification delivery timeout
	defer cancel()
	_, _, err := nativecmd.PowerShell(ctx, windowsToastScript(n.Summary, n.Body))
	if err != nil {
		return 0, fmt.Errorf("Windows toast notification failed: %w", err)
	}
	return w.seq.Add(1), nil
}
