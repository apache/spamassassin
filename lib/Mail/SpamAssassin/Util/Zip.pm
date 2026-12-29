# <@LICENSE>
# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements.  See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to you under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License.  You may obtain a copy of the License at:
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
# </@LICENSE>

=head1 NAME

Mail::SpamAssassin::Util::Zip - read zip archives within a size limit

=head1 SYNOPSIS

  use Mail::SpamAssassin::Util::Zip;

  my $zip = Mail::SpamAssassin::Util::Zip::open_zip(\$data) or return;
  foreach my $member ($zip->members()) {
    my ($content, $used) =
      Mail::SpamAssassin::Util::Zip::member_contents($member, $limit);
  }

=head1 DESCRIPTION

Reads zip archives held in memory with L<Archive::Zip> 1.34 or later,
uncompressing members in small steps so that the output never goes far past the
caller's limit.  The sizes declared in an archive are not trusted.

Several zip archives joined end to end, a known way of hiding files from zip
readers that show only the first or only the last, are all read.

=cut

package Mail::SpamAssassin::Util::Zip;

use strict;
use warnings;
use re 'taint';

use Mail::SpamAssassin::Logger;

use constant HAS_ARCHIVE_ZIP =>
  eval { require Archive::Zip; Archive::Zip->VERSION(1.34); 1 };

# 1 KB of deflated input uncompresses to at most about 1 MB
use constant CHUNK_SIZE => 1024;

# joined archives tried from the start of the data, besides the last one
use constant MAX_ARCHIVES => 4;

=over 4

=item open_zip(\$data, $max_headers)

Returns an object for the zip archives in C<$data>, or undef if Archive::Zip
1.34 or later is not installed or no zip archive can be read from the data.  Of
joined archives, up to 4 are read from the start of the data, and the last one
is always read.  C<$data> must not change while the object is in use.

With C<$max_headers>, no more Archive::Zip member objects than that are made.
Data with more zip headers is not read: see C<header_count>.

The object's C<members>, C<memberNamed> and C<membersMatching> methods work as
those of L<Archive::Zip> do, over all the archives read, the last one first.

=cut

sub open_zip {
  my ($dataref, $max_headers) = @_;
  return unless HAS_ARCHIVE_ZIP;

  # a read makes no more objects than the data has headers; $room is how many
  # the reads before it may have made for the total to stay within the limit
  my $room;
  if (defined $max_headers) {
    $room = $max_headers - header_count($dataref, $max_headers + 1);
    return if $room < 0;
  }

  # an archive ends with its end of central directory record: a signature,
  # disk numbers, entry counts, the central directory's size and offset, and a
  # comment.  Read the data up to each such record that declares entries and
  # follows a central directory, leaving out the comment, which may itself
  # contain a signature or another archive.
  my @ends;
  my $pos = 0;
  while (@ends < MAX_ARCHIVES
         && ($pos = index($$dataref, "PK\x05\x06", $pos)) >= 0) {
    my $sig = $pos;
    $pos += 4;
    next if $sig + 22 > length($$dataref);
    my ($entries, $cd_size, $cd_offset) =
      unpack('vVV', substr($$dataref, $sig + 10, 10));
    next unless $entries && $cd_size >= 46 && $cd_size <= $sig
                && substr($$dataref, $sig - $cd_size, 4) eq "PK\x01\x02";
    # offsets count from the start of the archive, or of the data if they were
    # adjusted: see where the first entry is
    my $start = $sig - $cd_size - $cd_offset;
    my ($len, $offset) = unpack('x28vx12V', substr($$dataref, $sig - $cd_size, 46));
    my $first = $start + $offset;
    $start = 0 unless $start > 0 && $first + 30 + $len <= $sig
                      && substr($$dataref, $first, 4) eq "PK\x03\x04"
                      && substr($$dataref, $first + 26, 2) eq pack('v', $len)
                      && substr($$dataref, $first + 30, $len)
                         eq substr($$dataref, $sig - $cd_size + 46, $len);
    push @ends, [$start, $sig];
  }

  # Read the last archive first: most readers show that one.  An archive stored
  # inside another one ends before it.
  my @archives;
  if (!@ends || rindex($$dataref, "PK\x05\x06") > $ends[-1]->[1]) {
    # as Archive::Zip finds it in the whole data
    my $zip = _read_zip($dataref);
    push @archives, $zip if $zip;
    $room -= $zip->numberOfMembers() if $zip && defined $room;
  }
  foreach my $end (reverse @ends) {
    last if defined $room && $room < 0;
    my ($start, $sig) = @$end;
    my $part = substr($$dataref, $start, $sig + 20 - $start) . "\0\0";
    my $zip = _read_zip(\$part) or next;
    push @archives, $zip;
    $room -= $zip->numberOfMembers() if defined $room;
  }

  return unless @archives;
  return bless { archives => \@archives }, __PACKAGE__;
}

sub members {
  my ($self) = @_;
  return map { $_->members() } @{$self->{archives}};
}

sub memberNamed {
  my ($self, $name) = @_;
  foreach my $zip (@{$self->{archives}}) {
    my $member = $zip->memberNamed($name);
    return $member if $member;
  }
  return;
}

sub membersMatching {
  my ($self, @args) = @_;
  return map { $_->membersMatching(@args) } @{$self->{archives}};
}

sub _read_zip {
  my ($dataref) = @_;
  my $fh = Mail::SpamAssassin::Util::Zip::Handle->new($dataref);
  # Many folder entries can share one long header, which is read for each.  The
  # search for the end record reads up to about 1 MB.  Other data is read once.
  $fh->{left} = length($$dataref) + 2_000_000;
  my $old_handler = Archive::Zip::setErrorHandler(\&_zip_error);
  my $zip = Archive::Zip->new();
  my $status = $zip->readFromFileHandle($fh);
  delete $fh->{left};
  Archive::Zip::setErrorHandler($old_handler);
  return unless $status == Archive::Zip::AZ_OK();
  return $zip;
}

=item header_count(\$data, $stop)

Returns the number of zip header signatures in C<$data>, counting up to
C<$stop>.  Archive::Zip makes an object for each header that it reads on its
way through a central directory.  It takes neither their number nor their kind
from what the archive declares, so this count is what bounds the objects that
opening the data can make.  An archive has two or three headers for each of its
files.

=cut

sub header_count {
  my ($dataref, $stop) = @_;
  my $count = 0;
  while ($$dataref =~ /PK(?:\x01\x02|\x03\x04|\x05\x06|\x06\x06|\x06\x07|\x07\x08)/g) {
    last if ++$count >= $stop;
  }
  pos($$dataref) = undef;
  return $count;
}

=item member_contents($member, $limit)

Uncompresses the L<Archive::Zip::Member> C<$member>.  Returns the data, or undef
if the member is encrypted or a directory, cannot be read, or uncompresses to
more than C<$limit> bytes; and as a second value the number of bytes read, at
least 1 KB, or uncompressed, whichever is larger.  Callers should count it
against their limits whether or not the data is returned.

=back

=cut

sub member_contents {
  my ($member, $limit) = @_;
  return (undef, 0) if $member->isEncrypted() || $member->isDirectory();
  return (undef, 0) if $member->uncompressedSize() > $limit;

  my $old_handler = Archive::Zip::setErrorHandler(\&_zip_error);
  my $method = $member->desiredCompressionMethod(
                 Archive::Zip::COMPRESSION_STORED());
  my $status = $member->rewindData();
  my $data = '';
  my $read = CHUNK_SIZE;
  while ($status == Archive::Zip::AZ_OK()) {
    (my $chunk, $status) = $member->readChunk(CHUNK_SIZE);
    $read += CHUNK_SIZE if $status == Archive::Zip::AZ_OK();
    $data .= $$chunk if $status == Archive::Zip::AZ_OK()
                     || $status == Archive::Zip::AZ_STREAM_END();
    last if length($data) > $limit;
  }
  $member->endRead();
  $member->desiredCompressionMethod($method);
  Archive::Zip::setErrorHandler($old_handler);

  # Data can uncompress to less than its size, even to nothing.  The declared
  # sizes do not tell what was read: a data descriptor can change them.
  $read += length($member->localExtraField());
  my $used = length($data) > $read ? length($data) : $read;
  return (undef, $used) if length($data) > $limit
                        || $status != Archive::Zip::AZ_STREAM_END();
  return ($data, $used);
}

sub _zip_error {
  my ($msg) = @_;
  chomp $msg;
  dbg("zip: $msg");
}

# A read-only file handle on data in memory, for Archive::Zip.  It opens a real
# handle again for its members, which copies the data of an in-memory one.
# {left}, if set, is the number of bytes that may still be read.
package Mail::SpamAssassin::Util::Zip::Handle;

sub new {
  my ($class, $dataref) = @_;
  return bless { data => $dataref, pos => 0 }, $class;
}

sub opened { 1 }
sub binmode { 1 }
sub clearerr { 0 }
sub close { 1 }
sub tell { $_[0]->{pos} }

sub seek {
  my ($self, $offset, $whence) = @_;
  $offset += $self->{pos} if $whence == 1;
  $offset += length(${$self->{data}}) if $whence == 2;
  return 0 if $offset < 0;
  $self->{pos} = $offset;
  return 1;
}

sub read {
  my ($self, undef, $length) = @_;
  $_[1] = $self->{pos} < length(${$self->{data}}) && ($self->{left} // 1) > 0
          ? substr(${$self->{data}}, $self->{pos}, $length) : '';
  $self->{pos} += length($_[1]);
  $self->{left} -= length($_[1]) if defined $self->{left};
  return length($_[1]);
}

1;
