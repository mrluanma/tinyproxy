#!/usr/bin/perl -w

use strict;
use IO::Socket::INET;
use Errno qw(EINTR);

sub parse_addr {
	my $arg = shift;
	$arg =~ /^([^:]+):(\d+)$/ or die "invalid address '$arg'";
	return ($1, $2);
}

sub write_all {
	my ($sock, $data) = @_;
	while (length $data) {
		my $n = syswrite($sock, $data);
		die "write failed: $!" unless defined $n;
		substr($data, 0, $n) = '';
	}
}

sub read_all {
	my $sock = shift;
	my $out = '';
	for (;;) {
		my $n = sysread($sock, my $block, 65536);
		if (!defined $n) {
			next if $! == EINTR;
			die "read failed: $!";
		}
		last if $n == 0;
		$out .= $block;
	}
	return $out;
}

my ($proxy_host, $proxy_port) = parse_addr(shift @ARGV);
my ($backend_host, $backend_port) = parse_addr(shift @ARGV);

my $payload = join('', map { chr(32 + ($_ % 95)) } 0 .. 262143);
my $response = join('', map { chr(32 + (($_ * 7) % 95)) } 0 .. 262143);

pipe(my $ready_r, my $ready_w) or die "pipe failed: $!";
my $child = fork();
die "fork failed: $!" unless defined $child;

if ($child == 0) {
	close $ready_r;
	my $server = IO::Socket::INET->new(
		LocalAddr => $backend_host,
		LocalPort => $backend_port,
		Proto     => 'tcp',
		Listen    => 1,
		ReuseAddr => 1,
	);
	exit 2 unless $server;
	syswrite($ready_w, "ready\n");
	my $client = $server->accept();
	exit 3 unless $client;
	my $got = read_all($client);
	write_all($client, $response) if $got eq $payload;
	close $client;
	close $server;
	exit($got eq $payload ? 0 : 4);
}

close $ready_w;
$SIG{ALRM} = sub {
	kill 9, $child;
	die "half-close test timed out\n";
};
alarm 10;
sysread($ready_r, my $ready, 65536);
close $ready_r;

my $proxy = IO::Socket::INET->new(
	PeerAddr => $proxy_host,
	PeerPort => $proxy_port,
	Proto    => 'tcp',
) or die "cannot connect to proxy: $!";

write_all($proxy, "CONNECT $backend_host:$backend_port HTTP/1.0\015\012\015\012");
my $headers = '';
while (index($headers, "\015\012\015\012") < 0) {
	my $n = sysread($proxy, my $block, 1);
	die "CONNECT response failed" unless $n;
	$headers .= $block;
}
die "CONNECT refused: $headers" unless $headers =~ m{^HTTP/1\.[01] 200};

write_all($proxy, $payload);
shutdown($proxy, 1) or die "shutdown failed: $!";
my $got = read_all($proxy);
close $proxy;

alarm 0;
waitpid($child, 0);
my $child_status = $?;
exit($got eq $response && $child_status == 0 ? 0 : 1);
