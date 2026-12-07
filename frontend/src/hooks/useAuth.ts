import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import { CURRENT_USER_QUERY_KEY, fetchCurrentUser, login, logout } from '../services/auth'

interface LoginCredentials {
  username: string
  password: string
}

/** data is undefined while loading, null when signed out, or the User. */
export function useCurrentUser() {
  return useQuery({
    queryKey: CURRENT_USER_QUERY_KEY,
    queryFn: fetchCurrentUser,
    staleTime: 5 * 60_000,
    retry: false,
  })
}

export function useLogin() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ username, password }: LoginCredentials) => login(username, password),
    onSuccess: (user) => queryClient.setQueryData(CURRENT_USER_QUERY_KEY, user),
  })
}

export function useLogout() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: logout,
    onSuccess: () => {
      // Forget everything the last user could see, then mark nobody signed in.
      queryClient.removeQueries({
        predicate: (query) => query.queryKey[0] !== CURRENT_USER_QUERY_KEY[0],
      })
      queryClient.setQueryData(CURRENT_USER_QUERY_KEY, null)
    },
  })
}