/* Hand one input to GNU patch 2.8.1's patch-file parser.
   Compile this inside the configured patch tree. The only files created
   live under a fresh directory in /tmp, and those are removed before
   return. fatal() calls exit, which still runs the cleanup handler.
*/

#include <config.h>

#include "common.h"
#include "pch.h"

#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char cleanup_dir[PATH_MAX];
static int cleanup_ready;

static void wipe_dir (char const *dir);

static void
cleanup (void)
{
  if (cleanup_dir[0] == '\0')
    return;
  char saved[PATH_MAX];
  memcpy (saved, cleanup_dir, sizeof saved);
  cleanup_dir[0] = '\0';
  wipe_dir (saved);
}

static void
wipe_dir (char const *dir)
{
  DIR *handle = opendir (dir);
  if (!handle)
    return;
  struct dirent *entry;
  while ((entry = readdir (handle)) != NULL)
    {
      if (strcmp (entry->d_name, ".") == 0
          || strcmp (entry->d_name, "..") == 0)
        continue;
      if (strchr (entry->d_name, '/') != NULL)
        continue;
      char child[PATH_MAX];
      int wrote = snprintf (child, sizeof child, "%s/%s", dir, entry->d_name);
      if (wrote < 0 || (size_t) wrote >= sizeof child)
        continue;
      struct stat st;
      if (lstat (child, &st) != 0)
        continue;
      if (S_ISDIR (st.st_mode))
        wipe_dir (child);
      else
        unlink (child);
    }
  closedir (handle);
  rmdir (dir);
}

static int
write_input (char const *path, uint8_t const *data, size_t size)
{
  FILE *out = fopen (path, "wb");
  if (!out)
    return -1;
  if (size != 0 && fwrite (data, 1, size, out) != size)
    {
      fclose (out);
      return -1;
    }
  if (fclose (out) != 0)
    return -1;
  return 0;
}

int
LLVMFuzzerTestOneInput (uint8_t const *data, size_t size)
{
  char dir[] = "/tmp/darkcomb-parse-XXXXXX";
  if (mkdtemp (dir) == NULL)
    return 0;
  memcpy (cleanup_dir, dir, sizeof dir);
  if (!cleanup_ready)
    {
      atexit (cleanup);
      set_program_name ("patch-parse-fuzzer");
      cleanup_ready = 1;
    }

  char path[PATH_MAX];
  int wrote = snprintf (path, sizeof path, "%s/input.patch", dir);
  if (wrote < 0 || (size_t) wrote >= sizeof path || write_input (path, data, size) != 0)
    {
      cleanup ();
      return 0;
    }

  int here = open (".", O_RDONLY | O_DIRECTORY);
  if (here < 0 || chdir (dir) != 0 || freopen (path, "rb", stdin) == NULL)
    {
      if (here >= 0)
        close (here);
      cleanup ();
      return 0;
    }

  /* batch skips the "File to patch" prompt. Nothing is applied to a
     path outside this directory because the process is chdir'd here
     and inname is cleared. */
  free (inname);
  inname = NULL;
  batch = true;
  verbosity = SILENT;
  skip_rest_of_patch = false;

  open_patch_file ("-");
  mode_t file_type = 0;
  if (there_is_another_patch (true, &file_type) && diff_type != ED_DIFF)
    {
      int guard = 0;
      while (guard < 10000 && another_hunk (diff_type, false))
        guard++;
    }

  if (fchdir (here) != 0)
    {
      close (here);
      cleanup ();
      return 0;
    }
  close (here);
  cleanup ();
  return 0;
}
