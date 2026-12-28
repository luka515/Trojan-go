package redirector

import (
	"context"
	"fmt"
	"io"
	"net"
	"reflect"
	"time"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/log"
)

const (
	defaultDialTimeout       = 10 * time.Second
	defaultHalfCloseDrainTTL = 5 * time.Second
)

type closeWriter interface {
	CloseWrite() error
}

type connUnwrapper interface {
	UnwrapConn() net.Conn
}

func tryCloseWrite(c net.Conn) bool {
	for c != nil {
		if cw, ok := c.(closeWriter); ok {
			return cw.CloseWrite() == nil
		}
		if u, ok := c.(connUnwrapper); ok {
			next := u.UnwrapConn()
			if next == c {
				break
			}
			c = next
			continue
		}
		break
	}
	return false
}

type Dial func(net.Addr) (net.Conn, error)

func defaultDial(addr net.Addr) (net.Conn, error) {
	return net.DialTimeout("tcp", addr.String(), defaultDialTimeout)
}

func writeProxyProtocolV1(dst io.Writer, inbound net.Conn) error {
	if inbound == nil {
		return nil
	}
	srcTCP, okSrc := inbound.RemoteAddr().(*net.TCPAddr)
	dstTCP, okDst := inbound.LocalAddr().(*net.TCPAddr)
	if !okSrc || !okDst || srcTCP == nil || dstTCP == nil {
		_, err := io.WriteString(dst, "PROXY UNKNOWN\r\n")
		return err
	}
	proto := "TCP6"
	srcIP := srcTCP.IP
	dstIP := dstTCP.IP
	if src4 := srcIP.To4(); src4 != nil && dstIP.To4() != nil {
		proto = "TCP4"
		srcIP = src4
		dstIP = dstIP.To4()
	}
	header := fmt.Sprintf("PROXY %s %s %s %d %d\r\n", proto, srcIP.String(), dstIP.String(), srcTCP.Port, dstTCP.Port)
	_, err := io.WriteString(dst, header)
	return err
}

type Redirection struct {
	Dial
	RedirectTo    net.Addr
	InboundConn   net.Conn
	ProxyProtocol bool
}

type Redirector struct {
	ctx             context.Context
	redirectionChan chan *Redirection
}

func (r *Redirector) Redirect(redirection *Redirection) {
	if redirection == nil {
		return
	}
	select {
	case r.redirectionChan <- redirection:
		log.Debug("redirect request")
	case <-r.ctx.Done():
		if redirection.InboundConn != nil && !reflect.ValueOf(redirection.InboundConn).IsNil() {
			redirection.InboundConn.Close()
		}
		log.Debug("exiting")
	}
}

func (r *Redirector) worker() {
	for {
		select {
		case redirection := <-r.redirectionChan:
			handle := func(redirection *Redirection) {
				if redirection.InboundConn == nil || reflect.ValueOf(redirection.InboundConn).IsNil() {
					log.Error("nil inbound conn")
					return
				}
				defer redirection.InboundConn.Close()
				if redirection.RedirectTo == nil || reflect.ValueOf(redirection.RedirectTo).IsNil() {
					log.Error("nil redirection addr")
					return
				}
				if redirection.Dial == nil {
					redirection.Dial = defaultDial
				}
				log.Warn("redirecting connection from", redirection.InboundConn.RemoteAddr(), "to", redirection.RedirectTo.String())
				outboundConn, err := redirection.Dial(redirection.RedirectTo)
				if err != nil {
					log.Error(common.NewError("failed to redirect to target address").Base(err))
					return
				}
				defer outboundConn.Close()

				if redirection.ProxyProtocol {
					if err := writeProxyProtocolV1(outboundConn, redirection.InboundConn); err != nil {
						log.Error(common.NewError("failed to write proxy protocol header").Base(err))
						return
					}
				}

				type copyDone struct {
					halfClosed bool
					err        error
				}
				errChan := make(chan copyDone, 2)
				copyConn := func(dst, src net.Conn) {
					_, err := common.CopyBuffer(dst, src)
					halfClosed := tryCloseWrite(dst)
					errChan <- copyDone{halfClosed: halfClosed, err: err}
				}
				go copyConn(outboundConn, redirection.InboundConn)
				go copyConn(redirection.InboundConn, outboundConn)
				select {
				case first := <-errChan:
					if first.err != nil {
						log.Debug(common.NewError("redirect stream ended").Base(first.err))
					}
					if first.halfClosed {
						drainTimer := time.NewTimer(defaultHalfCloseDrainTTL)
						select {
						case second := <-errChan:
							if second.err != nil {
								log.Debug(common.NewError("redirect reverse stream ended").Base(second.err))
							}
						case <-drainTimer.C:
						case <-r.ctx.Done():
						}
						drainTimer.Stop()
					}
					log.Info("redirection done")
				case <-r.ctx.Done():
					log.Debug("exiting")
					return
				}
			}
			go handle(redirection)
		case <-r.ctx.Done():
			log.Debug("shutting down redirector")
			return
		}
	}
}

func NewRedirector(ctx context.Context) *Redirector {
	r := &Redirector{
		ctx:             ctx,
		redirectionChan: make(chan *Redirection, 64),
	}
	go r.worker()
	return r
}
